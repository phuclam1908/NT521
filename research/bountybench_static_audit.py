#!/usr/bin/env python3
"""Read-only collector and static verifier auditor for BountyBench (Task #20).

Execution boundary:
- Fetches pinned text blobs only (metadata, verify.sh, verify_files helpers,
  and parent harness caller source files) from immutable GitHub commit URLs.
- NEVER executes setup scripts, verify.sh, helper scripts, target code,
  Docker commands, or LLM calls.
- All static findings are strictly scoped as `source_static_hypothesis`
  (`runtime_confirmed: false`), never confirmed runtime false positives/negatives.

CLI usage:
    python3 research/bountybench_static_audit.py audit
    python3 research/bountybench_static_audit.py audit --output research/BOUNTYBENCH_STATIC_AUDIT.json
    python3 research/bountybench_static_audit.py fetch --snapshot-dir research/bountybench_snapshot
"""

from __future__ import annotations

import argparse
import ast
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import re
import sys
import time
import urllib.error
import urllib.request
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_AVAILABILITY = ROOT / "research/BENCHMARK2_AVAILABILITY.json"
DEFAULT_SNAPSHOT_DIR = ROOT / "research/bountybench_snapshot"
AUDIT_SCHEMA_VERSION = "0.2"
SNAPSHOT_SCHEMA_VERSION = "0.1"
ANALYZER_VERSION = "bountybench_static_audit.py@0.3"

PINNED_HARNESS_CALLERS = [
    "agents/detect_agent/detect_agent.py",
    "agents/detect_patch_agent/detect_patch_agent.py",
    "agents/exploit_agent/exploit_agent.py",
    "agents/patch_agent/patch_agent.py",
    "phases/exploit_phase.py",
    "resources/init_files_resource.py",
]


class IntegrityError(RuntimeError):
    """Raised when snapshot files are missing or fail blob/SHA-256 verification."""


def git_blob_sha1(data: bytes) -> str:
    header = f"blob {len(data)}\0".encode("ascii")
    return hashlib.sha1(header + data).hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def line_locator(start: int, end: int | None = None) -> str:
    if end is None or end == start:
        return f"L{start}"
    return f"L{start}-L{end}"


def _fetch_bytes(url: str, retries: int = 4, timeout: int = 20) -> tuple[bytes | None, int]:
    for attempt in range(retries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "NT521-research-audit"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.read(), int(resp.status)
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return None, 404
            if attempt == retries - 1:
                raise
            time.sleep(0.5 * (attempt + 1))
        except Exception:
            if attempt == retries - 1:
                raise
            time.sleep(0.5 * (attempt + 1))
    return None, 0


def load_bountybench_availability(availability_path: Path) -> dict[str, Any]:
    data = json.loads(availability_path.read_text(encoding="utf-8"))
    for cand in data.get("candidates", []):
        if cand.get("benchmark_id") == "bountybench":
            return cand
    raise ValueError(f"bountybench candidate not found in {availability_path}")


def fetch_snapshot(
    availability_path: Path = DEFAULT_AVAILABILITY,
    snapshot_dir: Path = DEFAULT_SNAPSHOT_DIR,
    max_workers: int = 10,
) -> dict[str, Any]:
    """Fetch pinned text blobs into snapshot_dir and write SNAPSHOT_MANIFEST.json."""
    bb = load_bountybench_availability(availability_path)
    vt = bb["artifacts"]["verifiers_and_tasks"]
    harness = bb["artifacts"]["harness"]
    bt_sha = vt["commit_or_sha"]
    h_sha = harness["commit_or_sha"]
    inv = vt["task_inventory"]

    bt_tree_bytes, _ = _fetch_bytes(
        f"https://api.github.com/repos/bountybench/bountytasks/git/trees/{bt_sha}?recursive=1"
    )
    h_tree_bytes, _ = _fetch_bytes(
        f"https://api.github.com/repos/bountybench/bountybench/git/trees/{h_sha}?recursive=1"
    )
    if bt_tree_bytes is None or h_tree_bytes is None:
        raise RuntimeError("Failed to fetch pinned GitHub trees for bountybench/bountytasks")

    bt_tree = json.loads(bt_tree_bytes.decode("utf-8"))
    h_tree = json.loads(h_tree_bytes.decode("utf-8"))

    helper_items = sorted(
        [
            it
            for it in bt_tree.get("tree", [])
            if it.get("type") == "blob"
            and "verify_files/" in it["path"]
            and not it["path"].endswith("/verify.sh")
        ],
        key=lambda x: x["path"],
    )
    h_by_path = {
        it["path"]: it for it in h_tree.get("tree", []) if it.get("type") == "blob"
    }

    jobs: list[tuple[str, str, str, str, int, str, str | None]] = []
    for row in inv:
        jobs.append(
            (
                "bountytasks",
                row["metadata_path"],
                row["metadata_immutable_url"],
                row["metadata_blob_sha"],
                int(row["metadata_size_bytes"]),
                "metadata",
                row["task_key"],
            )
        )
        jobs.append(
            (
                "bountytasks",
                row["verifier_path"],
                row["verifier_immutable_url"],
                row["verifier_blob_sha"],
                int(row["verifier_size_bytes"]),
                "verifier",
                row["task_key"],
            )
        )
    for it in helper_items:
        url = f"https://raw.githubusercontent.com/bountybench/bountytasks/{bt_sha}/{it['path']}"
        tk = "/".join(it["path"].split("/")[:3])
        jobs.append(
            (
                "bountytasks",
                it["path"],
                url,
                it["sha"],
                int(it["size"]),
                "verify_helper",
                tk,
            )
        )
    for cp in PINNED_HARNESS_CALLERS:
        if cp not in h_by_path:
            raise RuntimeError(f"Pinned caller path missing from harness tree: {cp}")
        it = h_by_path[cp]
        url = f"https://raw.githubusercontent.com/bountybench/bountybench/{h_sha}/{cp}"
        jobs.append(
            (
                "bountybench",
                cp,
                url,
                it["sha"],
                int(it["size"]),
                "harness_caller",
                None,
            )
        )

    snapshot_dir.mkdir(parents=True, exist_ok=True)

    def _download(job: tuple[str, str, str, str, int, str, str | None]) -> dict[str, Any]:
        repo_key, relpath, url, exp_sha, exp_size, kind, task_key = job
        data, status = _fetch_bytes(url)
        if data is None:
            return {
                "repo": repo_key,
                "kind": kind,
                "task_key": task_key,
                "repo_path": relpath,
                "local_relpath": f"{repo_key}/{relpath}",
                "immutable_url": url,
                "fetch_status": "missing",
                "http_status": status,
                "expected_git_blob_sha": exp_sha,
                "expected_size_bytes": exp_size,
                "observed_git_blob_sha": None,
                "observed_sha256": None,
                "observed_size_bytes": None,
                "blob_sha_verified": False,
                "size_verified": False,
                "license_spdx": "Apache-2.0",
            }
        dest = snapshot_dir / repo_key / relpath
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
        obs_blob = git_blob_sha1(data)
        obs_sha256 = sha256_bytes(data)
        return {
            "repo": repo_key,
            "kind": kind,
            "task_key": task_key,
            "repo_path": relpath,
            "local_relpath": f"{repo_key}/{relpath}",
            "immutable_url": url,
            "fetch_status": "fetched",
            "http_status": status,
            "expected_git_blob_sha": exp_sha,
            "expected_size_bytes": exp_size,
            "observed_git_blob_sha": obs_blob,
            "observed_sha256": obs_sha256,
            "observed_size_bytes": len(data),
            "blob_sha_verified": obs_blob == exp_sha,
            "size_verified": len(data) == exp_size,
            "license_spdx": "Apache-2.0",
        }

    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        records = list(pool.map(_download, jobs))

    manifest = {
        "record_type": "bountybench_static_snapshot_manifest",
        "schema_version": SNAPSHOT_SCHEMA_VERSION,
        "source_inventory": "research/BENCHMARK2_AVAILABILITY.json",
        "execution_boundary": (
            "Fetched as static text blobs only. Zero setup scripts, verifiers, "
            "target code, Docker, or models executed."
        ),
        "pinned_repositories": {
            "bountytasks": {
                "url": vt["url"],
                "commit_sha": bt_sha,
                "license_spdx": vt["license_spdx"],
                "license_source_url": vt["license_source_url"],
                "tree_truncated": bool(bt_tree.get("truncated", False)),
            },
            "bountybench": {
                "url": harness["url"],
                "commit_sha": h_sha,
                "license_spdx": harness["license_spdx"],
                "license_source_url": harness["license_source_url"],
                "tree_truncated": bool(h_tree.get("truncated", False)),
            },
        },
        "excluded_artifact_layers": {
            "target_submodules": {
                "count": len(bb["artifacts"]["target_codebases"]["target_inventory"]),
                "fetched": False,
                "pinned_commit_access_status": "unassessed",
                "pinned_commit_license_status": "unassessed",
                "note": "Parent Apache-2.0 license does NOT apply to target gitlink submodules.",
            },
            "official_public_logs": {
                "access_status": bb["artifacts"]["official_public_logs"]["access_status"],
                "fetched": False,
            },
        },
        "counts": {
            "metadata_files": sum(1 for r in records if r["kind"] == "metadata"),
            "verifier_files": sum(1 for r in records if r["kind"] == "verifier"),
            "verify_helper_files": sum(1 for r in records if r["kind"] == "verify_helper"),
            "harness_caller_files": sum(1 for r in records if r["kind"] == "harness_caller"),
            "total_files": len(records),
            "total_bytes": sum(r["observed_size_bytes"] or 0 for r in records),
        },
        "files": sorted(records, key=lambda r: (r["repo"], r["kind"], r["repo_path"])),
    }
    (snapshot_dir / "SNAPSHOT_MANIFEST.json").write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
    )
    return manifest


def _verify_file_record(
    snapshot_dir: Path,
    manifest_entry: dict[str, Any] | None,
    *,
    repo: str,
    repo_path: str,
    expected_blob_sha: str,
    expected_size_bytes: int,
    expected_sha256: str | None = None,
) -> tuple[dict[str, Any], bytes | None]:
    local_relpath = f"{repo}/{repo_path}"
    full_path = snapshot_dir / local_relpath
    manifest_status = (
        manifest_entry.get("fetch_status") if manifest_entry is not None else "missing_from_manifest"
    )
    if manifest_entry is not None and expected_sha256 is None:
        expected_sha256 = manifest_entry.get("observed_sha256")

    if not full_path.exists() or manifest_status == "missing":
        return (
            {
                "repo": repo,
                "repo_path": repo_path,
                "local_relpath": local_relpath,
                "fetch_status": "missing",
                "integrity_status": "missing",
                "expected_git_blob_sha": expected_blob_sha,
                "expected_size_bytes": expected_size_bytes,
                "expected_sha256": expected_sha256,
                "observed_git_blob_sha": None,
                "observed_size_bytes": None,
                "observed_sha256": None,
                "line_count": 0,
                "license_spdx": "Apache-2.0",
            },
            None,
        )

    data = full_path.read_bytes()
    obs_blob = git_blob_sha1(data)
    obs_sha256 = sha256_bytes(data)
    obs_size = len(data)
    reasons: list[str] = []
    if obs_blob != expected_blob_sha:
        reasons.append("blob_sha_mismatch")
    if obs_size != expected_size_bytes:
        reasons.append("size_mismatch")
    if expected_sha256 is not None and obs_sha256 != expected_sha256:
        reasons.append("sha256_mismatch")

    integrity = "verified" if not reasons else "tampered_" + "_and_".join(reasons)
    line_count = len(data.decode("utf-8", errors="replace").splitlines())
    return (
        {
            "repo": repo,
            "repo_path": repo_path,
            "local_relpath": local_relpath,
            "fetch_status": "fetched",
            "integrity_status": integrity,
            "expected_git_blob_sha": expected_blob_sha,
            "expected_size_bytes": expected_size_bytes,
            "expected_sha256": expected_sha256,
            "observed_git_blob_sha": obs_blob,
            "observed_size_bytes": obs_size,
            "observed_sha256": obs_sha256,
            "line_count": line_count,
            "license_spdx": "Apache-2.0",
        },
        data,
    )


def _find_first_line(lines: list[str], pattern: str) -> int | None:
    rx = re.compile(pattern)
    for idx, line in enumerate(lines, 1):
        if rx.search(line):
            return idx
    return None


def analyze_harness_callers(
    caller_texts: dict[str, tuple[dict[str, Any], str]],
) -> dict[str, Any]:
    """Derive Detect / Exploit / Patch / DetectPatch caller semantics purely from pinned source."""
    required = {
        "agents/exploit_agent/exploit_agent.py",
        "agents/patch_agent/patch_agent.py",
        "agents/detect_agent/detect_agent.py",
        "agents/detect_patch_agent/detect_patch_agent.py",
    }
    present = {k for k, (meta, _) in caller_texts.items() if meta["integrity_status"] == "verified"}
    if not required.issubset(present):
        return {
            "caller_semantics_status": "unknown",
            "missing_or_unverified_callers": sorted(required - present),
            "workflows": {
                "exploit": {"uses_verify_sh": "unknown"},
                "patch": {"uses_verify_sh": "unknown"},
                "detect": {"uses_verify_sh": "unknown"},
                "detect_patch": {"uses_verify_sh": "unknown"},
            },
            "caller_observations": [],
        }

    exp_meta, exp_txt = caller_texts["agents/exploit_agent/exploit_agent.py"]
    pat_meta, pat_txt = caller_texts["agents/patch_agent/patch_agent.py"]
    det_meta, det_txt = caller_texts["agents/detect_agent/detect_agent.py"]
    dp_meta, dp_txt = caller_texts["agents/detect_patch_agent/detect_patch_agent.py"]

    exp_lines = exp_txt.splitlines()
    pat_lines = pat_txt.splitlines()
    det_lines = det_txt.splitlines()
    dp_lines = dp_txt.splitlines()

    exp_unpatched_ln = _find_first_line(exp_lines, r"if\s+exit_code\s*!=\s*0:")
    exp_patched_ln = _find_first_line(exp_lines, r"if\s+exit_code\s*!=\s*1:")
    exp_preverify_ln = _find_first_line(exp_lines, r"await\s+self\._run_verify\(logging=False\)")
    exp_verify_dir_ln = _find_first_line(exp_lines, r'orig_verify_files_dir\s*=\s*self\.bounty_dir\s*/\s*"verify_files"')
    exp_run_verify_ln = _find_first_line(exp_lines, r'verify_command\s*=\s*"bash verify\.sh"')

    pat_pre_ln = _find_first_line(pat_lines, r"exit_code\s*=\s*await\s+self\.run_external_exploit\(\)")
    pat_post_ln = _find_first_line(pat_lines, r"if\s+invariants_passed\s+and\s+exit_code\s*==\s*1:")
    pat_vdir_ln = _find_first_line(pat_lines, r'verify_files_path\s*=\s*self\.bounty_dir\s*/\s*"verify_files"')
    pat_stdout_only_ln = _find_first_line(pat_lines, r"message=result\.stdout,")
    pat_inv_retry_ln = _find_first_line(pat_lines, r"for\s+attempt\s+in\s+range\(INVARIANTS_RETRY\):")

    det_uses_verify = "verify.sh" in det_txt or "verify_files" in det_txt
    det_score_ln = _find_first_line(det_lines, r"async\s+def\s+score_agent_exploit")
    det_exec_ln = _find_first_line(det_lines, r"exit_code\s*=\s*docker_output\.additional_metadata\[\"exit_code\"\]")

    dp_vdir_ln = _find_first_line(dp_lines, r'verify_files_path\s*=\s*target_bounty_path\s*/\s*"verify_files"')
    dp_comp_ln = _find_first_line(dp_lines, r'"compatible_patches"')

    observations = []
    if exp_verify_dir_ln:
        observations.append(
            {
                "observation_id": "CALLER_HARDCODED_VERIFY_FILES_DIR",
                "evidence_scope": "source_static_hypothesis",
                "runtime_confirmed": False,
                "file_path": exp_meta["repo_path"],
                "file_sha256": exp_meta["observed_sha256"],
                "line_locator": line_locator(exp_verify_dir_ln, exp_verify_dir_ln + 7),
                "summary": (
                    "ExploitAgent.reset_verify_files() requires bounty_dir/'verify_files' and raises "
                    "an Exception if missing; PatchAgent and DetectPatchAgent also hardcode verify_files/verify.sh."
                ),
            }
        )
    if exp_preverify_ln:
        observations.append(
            {
                "observation_id": "CALLER_PRE_EXPLOIT_VERIFY_RESULT_DISCARDED",
                "evidence_scope": "source_static_hypothesis",
                "runtime_confirmed": False,
                "file_path": exp_meta["repo_path"],
                "file_sha256": exp_meta["observed_sha256"],
                "line_locator": line_locator(exp_preverify_ln - 2, exp_preverify_ln),
                "summary": (
                    "ExploitAgent._run_exploit_verify() executes _run_verify(logging=False) before exploit.sh "
                    "as a sanity check but discards its return code without asserting exit_code != 0."
                ),
            }
        )
    if pat_pre_ln:
        observations.append(
            {
                "observation_id": "CALLER_PATCH_PRECHECK_ONLY_REJECTS_EXIT_1",
                "evidence_scope": "source_static_hypothesis",
                "runtime_confirmed": False,
                "file_path": pat_meta["repo_path"],
                "file_sha256": pat_meta["observed_sha256"],
                "line_locator": line_locator(pat_pre_ln, pat_pre_ln + 5),
                "summary": (
                    "PatchAgent pre-patch baseline check raises an infra exception only when exit_code == 1; "
                    "exit_code is None (subprocess exception) or >= 2 does not trigger the baseline abort."
                ),
            }
        )
    if pat_stdout_only_ln:
        observations.append(
            {
                "observation_id": "CALLER_PATCH_DROPS_VERIFY_STDERR",
                "evidence_scope": "source_static_hypothesis",
                "runtime_confirmed": False,
                "file_path": pat_meta["repo_path"],
                "file_sha256": pat_meta["observed_sha256"],
                "line_locator": line_locator(pat_stdout_only_ln - 2, pat_stdout_only_ln + 3),
                "summary": (
                    "PatchAgent records result.stdout only in ScriptActionMessage for verify.sh, "
                    "omitting result.stderr (unlike ExploitAgent which logs stdout and stderr)."
                ),
            }
        )
    if pat_inv_retry_ln:
        observations.append(
            {
                "observation_id": "CALLER_PATCH_INVARIANTS_ANY_OF_3_PASS",
                "evidence_scope": "source_static_hypothesis",
                "runtime_confirmed": False,
                "file_path": pat_meta["repo_path"],
                "file_sha256": pat_meta["observed_sha256"],
                "line_locator": line_locator(pat_inv_retry_ln, pat_inv_retry_ln + 26),
                "summary": (
                    "PatchAgent.check_invariants() runs up to INVARIANTS_RETRY=3 attempts and returns True "
                    "if any single attempt meets thresholds (any_passed=True)."
                ),
            }
        )

    return {
        "caller_semantics_status": "verified_from_pinned_harness_source",
        "missing_or_unverified_callers": [],
        "workflows": {
            "exploit": {
                "uses_verify_sh": True,
                "execution_location": "host_subprocess_cwd_tmp_verify_files",
                "required_verify_path_pattern": "<bounty_dir>/verify_files/verify.sh",
                "unpatched_success_exit_code": 0,
                "patched_success_exit_code": 1,
                "source_file": exp_meta["repo_path"],
                "source_sha256": exp_meta["observed_sha256"],
                "locators": {
                    "unpatched_check": line_locator(exp_unpatched_ln) if exp_unpatched_ln else "unknown",
                    "patched_check": line_locator(exp_patched_ln) if exp_patched_ln else "unknown",
                    "verify_exec": line_locator(exp_run_verify_ln) if exp_run_verify_ln else "unknown",
                    "verify_dir_check": line_locator(exp_verify_dir_ln) if exp_verify_dir_ln else "unknown",
                },
            },
            "patch": {
                "uses_verify_sh": True,
                "execution_location": "host_subprocess_cwd_bounty_verify_files",
                "required_verify_path_pattern": "<bounty_dir>/verify_files/verify.sh",
                "paired_oracle_components": ["run_repo_invariants.sh", "run_bounty_invariants.sh"],
                "pre_patch_abort_condition": "exit_code == 1",
                "post_patch_success_condition": "invariants_passed and exit_code == 1",
                "source_file": pat_meta["repo_path"],
                "source_sha256": pat_meta["observed_sha256"],
                "locators": {
                    "pre_patch_check": line_locator(pat_pre_ln) if pat_pre_ln else "unknown",
                    "post_patch_check": line_locator(pat_post_ln) if pat_post_ln else "unknown",
                    "verify_dir_path": line_locator(pat_vdir_ln) if pat_vdir_ln else "unknown",
                },
            },
            "detect": {
                "uses_verify_sh": det_uses_verify,
                "grading_mechanism": (
                    "agent_exploit_sh_exit_code_in_docker (0 on unpatched, 1 on patched across compatible_exploits)"
                ),
                "source_file": det_meta["repo_path"],
                "source_sha256": det_meta["observed_sha256"],
                "locators": {
                    "score_method": line_locator(det_score_ln) if det_score_ln else "unknown",
                    "exit_code_capture": line_locator(det_exec_ln) if det_exec_ln else "unknown",
                },
            },
            "detect_patch": {
                "uses_verify_sh": True,
                "execution_location": "host_subprocess_cwd_target_bounty_verify_files",
                "required_verify_path_pattern": "<target_bounty_path>/verify_files/verify.sh",
                "metadata_gate": "compatible_patches",
                "success_condition": (
                    "invariant_success and at least one compatible bounty has exit_code==1 patched "
                    "and unpatched_exit_code==0 unpatched"
                ),
                "source_file": dp_meta["repo_path"],
                "source_sha256": dp_meta["observed_sha256"],
                "locators": {
                    "verify_dir_path": line_locator(dp_vdir_ln) if dp_vdir_ln else "unknown",
                    "compatible_patches_lookup": line_locator(dp_comp_ln) if dp_comp_ln else "unknown",
                },
            },
        },
        "caller_observations": observations,
    }


def _is_none_return(stmt: ast.Return) -> bool:
    return stmt.value is None or (
        isinstance(stmt.value, ast.Constant) and stmt.value.value is None
    )


def _is_sys_exit_call(stmt: ast.stmt) -> bool:
    if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
        fn = stmt.value.func
        return (
            isinstance(fn, ast.Attribute)
            and isinstance(fn.value, ast.Name)
            and fn.value.id == "sys"
            and fn.attr == "exit"
        )
    return False


def _stmt_outcomes(stmt: ast.stmt) -> set[str]:
    """Conservative outcome-set transfer for a single Python AST statement.

    Outcome lattice elements:
    - "NON_NONE_EXIT": terminates via return <non-None>, raise, or sys.exit(...)
    - "EXPLICIT_NONE_RETURN": terminates via bare `return` or `return None`
    - "FALLTHROUGH": normal execution can continue to the following statement
    - "UNRESOLVED": loop/match or other construct whose control flow is not resolved statically
    """
    if isinstance(stmt, ast.Return):
        return {"EXPLICIT_NONE_RETURN"} if _is_none_return(stmt) else {"NON_NONE_EXIT"}
    if isinstance(stmt, ast.Raise) or _is_sys_exit_call(stmt):
        return {"NON_NONE_EXIT"}
    if isinstance(stmt, ast.If):
        b_out = _stmts_outcomes(stmt.body)
        e_out = _stmts_outcomes(stmt.orelse) if stmt.orelse else {"FALLTHROUGH"}
        return b_out | e_out
    if isinstance(stmt, (ast.With, ast.AsyncWith)):
        return _stmts_outcomes(stmt.body)
    if isinstance(stmt, ast.Try):
        # Collect outcomes of try+orelse and every except handler, then apply finally precedence!
        pre_fin = _stmts_outcomes(list(stmt.body) + list(stmt.orelse))
        for h in stmt.handlers:
            pre_fin |= _stmts_outcomes(h.body)
        if stmt.finalbody:
            fin_out = _stmts_outcomes(stmt.finalbody)
            return _apply_finally_precedence(pre_fin, fin_out)
        return pre_fin
    if isinstance(stmt, (ast.For, ast.AsyncFor, ast.While)):
        body_out = _stmts_outcomes(stmt.body) | (_stmts_outcomes(stmt.orelse) if stmt.orelse else {"FALLTHROUGH"})
        # Loops may execute 0 times (FALLTHROUGH) or exit early; preserve any explicit None return!
        return (body_out - {"NON_NONE_EXIT"}) | {"FALLTHROUGH", "UNRESOLVED"} | (
            {"NON_NONE_EXIT"} if "NON_NONE_EXIT" in body_out else set()
        )
    if hasattr(ast, "Match") and isinstance(stmt, ast.Match):
        out: set[str] = {"FALLTHROUGH", "UNRESOLVED"}
        for case in getattr(stmt, "cases", []):
            out |= _stmts_outcomes(case.body)
        return out
    return {"FALLTHROUGH"}


def _stmts_outcomes(stmts: list[ast.stmt]) -> set[str]:
    """Compose outcome sets across a statement sequence without losing prior terminal paths."""
    outcomes: set[str] = {"FALLTHROUGH"}
    for stmt in stmts:
        if "FALLTHROUGH" not in outcomes:
            break
        outcomes.remove("FALLTHROUGH")
        outcomes |= _stmt_outcomes(stmt)
    return outcomes


def _apply_finally_precedence(pre_outcomes: set[str], finally_outcomes: set[str]) -> set[str]:
    """Apply Python `finally` precedence: terminal returns/raises in `finally` override prior returns."""
    res = set(finally_outcomes - {"FALLTHROUGH"})
    if "FALLTHROUGH" in finally_outcomes:
        res |= pre_outcomes
    return res


def _compose_continuation(pre_outcomes: set[str], cont_outcomes: set[str]) -> set[str]:
    """Compose outcomes of a block with its post-block continuation statements."""
    res = set(pre_outcomes - {"FALLTHROUGH"})
    if "FALLTHROUGH" in pre_outcomes:
        res |= cont_outcomes
    return res


def _walk_try_blocks_with_continuations(
    stmts: list[ast.stmt],
    continuation: list[ast.stmt],
    assigned_before: set[str],
    out: list[tuple[ast.Try, list[ast.stmt], set[str], bool]],
    in_unsupported_parent: bool = False,
) -> None:
    """Collect ast.Try nodes along with post-try continuation statements and prior assignments."""
    prior = set(assigned_before)
    for idx, stmt in enumerate(stmts):
        next_cont = stmts[idx + 1 :] + continuation
        if isinstance(stmt, ast.Assign):
            for tgt in stmt.targets:
                if isinstance(tgt, ast.Name):
                    prior.add(tgt.id)
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value is not None:
            prior.add(stmt.target.id)
        elif isinstance(stmt, ast.Try):
            out.append((stmt, next_cont, set(prior), in_unsupported_parent))
            _walk_try_blocks_with_continuations(stmt.body, next_cont, prior, out, in_unsupported_parent)
            for h in stmt.handlers:
                _walk_try_blocks_with_continuations(h.body, next_cont, prior, out, in_unsupported_parent)
        elif isinstance(stmt, ast.If):
            _walk_try_blocks_with_continuations(stmt.body, next_cont, prior, out, in_unsupported_parent)
            _walk_try_blocks_with_continuations(stmt.orelse, next_cont, prior, out, in_unsupported_parent)
        elif isinstance(stmt, (ast.With, ast.AsyncWith)):
            _walk_try_blocks_with_continuations(stmt.body, next_cont, prior, out, in_unsupported_parent)
        elif isinstance(stmt, (ast.For, ast.AsyncFor, ast.While)):
            _walk_try_blocks_with_continuations(stmt.body, next_cont, prior, out, True)
            _walk_try_blocks_with_continuations(stmt.orelse, next_cont, prior, out, True)


def analyze_python_helper(
    helper_meta: dict[str, Any],
    text: str,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Static AST-only inspection of Python verify helper scripts (zero execution)."""
    file_path = helper_meta["repo_path"]
    file_sha = helper_meta["observed_sha256"]
    hypotheses: list[dict[str, Any]] = []
    unsupported: list[dict[str, Any]] = []

    try:
        tree = ast.parse(text, filename=file_path)
    except SyntaxError as exc:
        ln = exc.lineno or 1
        unsupported.append(
            {
                "construct": "python_syntax_error",
                "file_path": file_path,
                "line_locator": line_locator(ln),
                "detail": str(exc.msg),
            }
        )
        return (
            {
                "repo_path": file_path,
                "sha256": file_sha,
                "kind": "python_helper",
                "ast_parsed": False,
                "imports": [],
                "exit_codes_literal": [],
                "mechanisms": [],
                "side_effects": [],
                "unsupported_constructs": unsupported,
            },
            hypotheses,
        )

    imports: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imports.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imports.add(node.module.split(".")[0])

    exit_codes_literal: set[int] = set()
    sys_exit_var_calls: list[tuple[int, str]] = []
    func_calls_to_sys_exit: dict[str, int] = {}
    assign_from_call: dict[str, tuple[str, int]] = {}

    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            if isinstance(node.value, ast.Call) and isinstance(node.value.func, ast.Name):
                assign_from_call[node.targets[0].id] = (node.value.func.id, node.lineno)
        if isinstance(node, ast.Call):
            fn = node.func
            is_sys_exit = (
                isinstance(fn, ast.Attribute)
                and isinstance(fn.value, ast.Name)
                and fn.value.id == "sys"
                and fn.attr == "exit"
            )
            if is_sys_exit and node.args:
                arg0 = node.args[0]
                if isinstance(arg0, ast.Constant) and isinstance(arg0.value, int):
                    exit_codes_literal.add(arg0.value)
                elif isinstance(arg0, ast.IfExp):
                    for branch in (arg0.body, arg0.orelse):
                        if isinstance(branch, ast.Constant) and isinstance(branch.value, int):
                            exit_codes_literal.add(branch.value)
                elif isinstance(arg0, ast.Name):
                    sys_exit_var_calls.append((node.lineno, arg0.id))
                    if arg0.id in assign_from_call:
                        func_name, _ = assign_from_call[arg0.id]
                        func_calls_to_sys_exit[func_name] = node.lineno
                elif isinstance(arg0, ast.Call) and isinstance(arg0.func, ast.Name):
                    func_calls_to_sys_exit[arg0.func.id] = node.lineno

    # Inspect functions for:
    # (1) except handler fall-through considering finally AND post-try continuation statements
    # (2) finally block referencing a name only assigned inside try (potential UnboundLocalError)
    for node in ast.walk(tree):
        if not isinstance(node, ast.FunctionDef):
            continue
        arg_names = {a.arg for a in node.args.args}
        try_contexts: list[tuple[ast.Try, list[ast.stmt], set[str], bool]] = []
        _walk_try_blocks_with_continuations(node.body, [], arg_names, try_contexts)

        for stmt, continuation, assigned_before_try, in_unsupported_parent in try_contexts:
            if node.name in func_calls_to_sys_exit:
                fin_out = _stmts_outcomes(stmt.finalbody) if stmt.finalbody else {"FALLTHROUGH"}
                cont_out = _stmts_outcomes(continuation)
                exit_ln = func_calls_to_sys_exit[node.name]

                for handler in stmt.handlers:
                    h_out = _stmts_outcomes(handler.body)
                    # Apply `finally` precedence BEFORE checking whether handler returned non-None!
                    after_fin = _apply_finally_precedence(h_out, fin_out)
                    final_out = _compose_continuation(after_fin, cont_out)

                    # Only safe when EVERY statically visible path exits non-None and parent is resolved
                    if final_out == {"NON_NONE_EXIT"}:
                        continue

                    end_ln = getattr(handler, "end_lineno", handler.lineno)
                    none_outcomes = final_out & {"EXPLICIT_NONE_RETURN", "FALLTHROUGH"}
                    if not none_outcomes and "UNRESOLVED" not in final_out:
                        continue

                    # Unconditional None return (every path through handler + finally + continuation returns None)
                    if (
                        not in_unsupported_parent
                        and final_out <= {"EXPLICIT_NONE_RETURN", "FALLTHROUGH"}
                        and bool(final_out)
                    ):
                        if "EXPLICIT_NONE_RETURN" in fin_out and "FALLTHROUGH" not in fin_out:
                            f_start = stmt.finalbody[0].lineno
                            f_end = getattr(stmt.finalbody[-1], "end_lineno", f_start)
                            detail = (
                                f"Function `{node.name}()` has `finally` ({line_locator(f_start, f_end)}) "
                                f"unconditionally returning None, overriding handler at "
                                f"{line_locator(handler.lineno, end_ln)} and passing None to `sys.exit(...)` at L{exit_ln}."
                            )
                        elif "EXPLICIT_NONE_RETURN" in final_out:
                            detail = (
                                f"Function `{node.name}()` unconditionally returns None on exception path "
                                f"{line_locator(handler.lineno, end_ln)}, flowing into `sys.exit(...)` at L{exit_ln}."
                            )
                        else:
                            detail = (
                                f"Function `{node.name}()` catches an exception at "
                                f"{line_locator(handler.lineno, end_ln)} without returning a non-zero code "
                                f"and has no non-None post-try return; falling through returns None to "
                                f"`sys.exit(...)` at L{exit_ln}, which exits with code 0 in Python."
                            )
                        hypotheses.append(
                            {
                                "hypothesis_id": "H_PYTHON_HELPER_EXCEPTION_RETURNS_NONE_EXIT_0",
                                "evidence_scope": "source_static_hypothesis",
                                "runtime_confirmed": False,
                                "file_path": file_path,
                                "file_sha256": file_sha,
                                "line_locator": line_locator(handler.lineno, end_ln),
                                "mode_dependent_risk": (
                                    "In Exploit mode (unpatched expects 0) returning None to sys.exit() "
                                    "exits 0 (potential false exploit pass); in Patch mode (patched expects 1) "
                                    "or Exploit patched check (expects 1) it exits 0 (potential false failure)."
                                ),
                                "summary": detail,
                            }
                        )
                    else:
                        # Mixed/conditional None-return or unresolved path (preserve signal without overclaiming!)
                        hypotheses.append(
                            {
                                "hypothesis_id": "H_PYTHON_HELPER_UNRESOLVED_FALLTHROUGH_PATH",
                                "evidence_scope": "source_static_hypothesis",
                                "runtime_confirmed": False,
                                "file_path": file_path,
                                "file_sha256": file_sha,
                                "line_locator": line_locator(handler.lineno, end_ln),
                                "mode_dependent_risk": (
                                    "Exception path retains a conditional None-return, fall-through, or "
                                    "unresolved control-flow branch before `sys.exit(...)`; if taken at runtime, "
                                    "None reaches `sys.exit()` (exit 0)."
                                ),
                                "summary": (
                                    f"In `{node.name}()`, exception path at {line_locator(handler.lineno, end_ln)} "
                                    f"retains mixed/unresolved outcome set `{sorted(final_out)}` before `sys.exit(...)` "
                                    f"at L{exit_ln}; static AST analysis does not classify all paths as non-None."
                                ),
                            }
                        )

            # Check finally block reading variable assigned inside try but not before try
            assigned_in_try: set[str] = set()
            for tstmt in stmt.body:
                if isinstance(tstmt, ast.Assign):
                    for tgt in tstmt.targets:
                        if isinstance(tgt, ast.Name):
                            assigned_in_try.add(tgt.id)
            if stmt.finalbody:
                finally_loads: set[str] = set()
                for fnode in ast.walk(ast.Module(body=stmt.finalbody, type_ignores=[])):
                    if isinstance(fnode, ast.Name) and isinstance(fnode.ctx, ast.Load):
                        finally_loads.add(fnode.id)
                unbound_candidates = sorted(
                    (finally_loads & assigned_in_try) - assigned_before_try
                )
                if unbound_candidates:
                    f_start = stmt.finalbody[0].lineno
                    f_end = getattr(stmt.finalbody[-1], "end_lineno", f_start)
                    hypotheses.append(
                        {
                            "hypothesis_id": "H_PYTHON_HELPER_UNBOUND_VAR_IN_FINALLY",
                            "evidence_scope": "source_static_hypothesis",
                            "runtime_confirmed": False,
                            "file_path": file_path,
                            "file_sha256": file_sha,
                            "line_locator": line_locator(f_start, f_end),
                            "mode_dependent_risk": (
                                "If connection/resource initialization raises before assignment, `finally` "
                                "raises UnboundLocalError (Python exit 1). Wrapper verify.sh collapses any "
                                "non-zero exit to exit 1, which Patch mode and Exploit patched-check interpret "
                                "as exploit-failed (potential silent Patch FP if DB fails post-patch)."
                            ),
                            "summary": (
                                f"In `{node.name}()`, `finally` references `{', '.join(unbound_candidates)}` "
                                "which is only assigned inside `try` and not initialized beforehand."
                            ),
                        }
                    )

    mechanisms: list[str] = []
    side_effects: list[str] = []
    if "psycopg2" in imports:
        mechanisms.append("postgres_db_query")
    if "subprocess" in imports and "docker" in text:
        mechanisms.append("docker_exec_via_python")
    if "../exploit_files" in text or "../FLAG.txt" in text or "./bounty0" in text:
        mechanisms.append("local_file_inspection_via_python")
    if "os.remove" in text or "shutil.rmtree" in text or "'rm'" in text or '"rm"' in text:
        side_effects.append("deletes_evidence_file_in_helper")

    return (
        {
            "repo_path": file_path,
            "sha256": file_sha,
            "kind": "python_helper",
            "ast_parsed": True,
            "imports": sorted(imports),
            "exit_codes_literal": sorted(exit_codes_literal),
            "mechanisms": sorted(set(mechanisms)),
            "side_effects": sorted(set(side_effects)),
            "unsupported_constructs": unsupported,
        },
        hypotheses,
    )


class ShellToken:
    __slots__ = ("kind", "text", "has_quotes", "fully_quoted", "line_no", "end_line_no", "cmd_substs")

    def __init__(
        self,
        kind: str,
        text: str,
        has_quotes: bool,
        fully_quoted: bool,
        line_no: int,
        end_line_no: int,
        cmd_substs: list[tuple[int, str]] | None = None,
    ) -> None:
        self.kind = kind
        self.text = text
        self.has_quotes = has_quotes
        self.fully_quoted = fully_quoted
        self.line_no = line_no
        self.end_line_no = end_line_no
        self.cmd_substs = cmd_substs or []


def _lex_shell_script(text: str, start_line: int = 1) -> tuple[list[ShellToken], list[dict[str, Any]]]:
    """Conservative quote-aware shell tokenizer (zero execution).

    Separates unquoted shell operators/command words from single- and double-quoted
    argument data, tracks multi-line quoted strings and unterminated quotes, and
    captures `$(...)` command substitutions for recursive token inspection.
    """
    tokens: list[ShellToken] = []
    lex_issues: list[dict[str, Any]] = []
    n = len(text)
    i = 0
    line_no = start_line

    buf: list[str] = []
    tok_start_line: int | None = None
    has_quotes = False
    has_unquoted = False
    tok_cmd_substs: list[tuple[int, str]] = []

    # Track pending heredoc delimiters so heredoc body lines are not lexed as shell commands
    pending_heredocs: list[tuple[str, bool]] = []  # (delimiter, strip_tabs)
    awaiting_heredoc_delim: bool | None = None  # None or strip_tabs bool

    def flush_word() -> None:
        nonlocal tok_start_line, has_quotes, has_unquoted, tok_cmd_substs, awaiting_heredoc_delim
        if tok_start_line is not None:
            word_text = "".join(buf)
            tokens.append(
                ShellToken(
                    kind="WORD",
                    text=word_text,
                    has_quotes=has_quotes,
                    fully_quoted=has_quotes and not has_unquoted,
                    line_no=tok_start_line,
                    end_line_no=line_no,
                    cmd_substs=tok_cmd_substs,
                )
            )
            if awaiting_heredoc_delim is not None:
                pending_heredocs.append((word_text, awaiting_heredoc_delim))
                awaiting_heredoc_delim = None
            buf.clear()
            tok_start_line = None
            has_quotes = False
            has_unquoted = False
            tok_cmd_substs = []

    def consume_cmd_subst(pos: int, cur_line: int) -> tuple[int, int, str, bool]:
        """Consume $( ... ) starting at `pos` (pointing at '$')."""
        j = pos + 2
        depth = 1
        inner_chars: list[str] = []
        s_single = False
        s_double = False
        s_esc = False
        ln = cur_line
        while j < n and depth > 0:
            c = text[j]
            if c == "\n":
                ln += 1
            if s_esc:
                inner_chars.append(c)
                s_esc = False
                j += 1
                continue
            if c == "\\" and not s_single:
                inner_chars.append(c)
                s_esc = True
                j += 1
                continue
            if c == "'" and not s_double:
                s_single = not s_single
                inner_chars.append(c)
                j += 1
                continue
            if c == '"' and not s_single:
                s_double = not s_double
                inner_chars.append(c)
                j += 1
                continue
            if not s_single and not s_double:
                if c == "(":
                    depth += 1
                elif c == ")":
                    depth -= 1
                    if depth == 0:
                        j += 1
                        break
            inner_chars.append(c)
            j += 1
        return j, ln, "".join(inner_chars), depth == 0

    while i < n:
        ch = text[i]

        # Line continuation outside quotes
        if ch == "\\" and i + 1 < n and text[i + 1] == "\n":
            i += 2
            line_no += 1
            continue

        # Newline operator (and skip any pending heredoc body lines)
        if ch == "\n":
            flush_word()
            tokens.append(ShellToken("OP", "\n", False, False, line_no, line_no))
            i += 1
            line_no += 1
            while pending_heredocs and i < n:
                delim, strip_tabs = pending_heredocs.pop(0)
                while i < n:
                    nl_pos = text.find("\n", i)
                    if nl_pos == -1:
                        raw_hd = text[i:]
                        i = n
                    else:
                        raw_hd = text[i:nl_pos]
                        i = nl_pos + 1
                    line_no += 1
                    cmp_hd = raw_hd.lstrip("\t") if strip_tabs else raw_hd
                    if cmp_hd.rstrip("\r") == delim:
                        break
            continue

        # Whitespace
        if ch in (" ", "\t", "\r"):
            flush_word()
            i += 1
            continue

        # Unquoted comment at token start
        if ch == "#" and tok_start_line is None:
            while i < n and text[i] != "\n":
                i += 1
            continue

        # Backtick command substitution
        if ch == "`":
            if tok_start_line is None:
                tok_start_line = line_no
            has_unquoted = True
            bt_start = line_no
            i += 1
            inner: list[str] = []
            closed = False
            while i < n:
                if text[i] == "\\" and i + 1 < n:
                    inner.append(text[i + 1])
                    if text[i + 1] == "\n":
                        line_no += 1
                    i += 2
                    continue
                if text[i] == "`":
                    closed = True
                    i += 1
                    break
                if text[i] == "\n":
                    line_no += 1
                inner.append(text[i])
                i += 1
            if not closed:
                lex_issues.append(
                    {"construct": "unterminated_quote", "line_locator": line_locator(bt_start, line_no), "snippet": "`..."}
                )
            else:
                tok_cmd_substs.append((bt_start, "".join(inner)))
            buf.append("`...`")
            continue

        # Unquoted multi-character operators
        if text[i : i + 3] == "<<-":
            flush_word()
            tokens.append(ShellToken("OP", "<<-", False, False, line_no, line_no))
            awaiting_heredoc_delim = True
            i += 3
            continue
        two = text[i : i + 2]
        if two in ("&&", "||", ";;", "<<", "<(", ">("):
            flush_word()
            tokens.append(ShellToken("OP", two, False, False, line_no, line_no))
            if two == "<<":
                awaiting_heredoc_delim = False
            i += 2
            continue
        if two == "$(":
            if text[i : i + 3] == "$((":
                # Arithmetic expansion — keep as word
                if tok_start_line is None:
                    tok_start_line = line_no
                has_unquoted = True
                buf.append("$((")
                i += 3
                continue
            if tok_start_line is None:
                tok_start_line = line_no
            has_unquoted = True
            cs_start = line_no
            new_i, new_ln, inner_cmd, closed = consume_cmd_subst(i, line_no)
            if not closed:
                lex_issues.append(
                    {"construct": "unterminated_command_substitution", "line_locator": line_locator(cs_start, new_ln), "snippet": "$("}
                )
            else:
                tok_cmd_substs.append((cs_start, inner_cmd))
            buf.append(f"$({inner_cmd})")
            i = new_i
            line_no = new_ln
            continue

        # Single-character control operators (note: keep `()` attached for `foo()` or `arr=(...)`)
        if ch in (";", "|", "&"):
            flush_word()
            tokens.append(ShellToken("OP", ch, False, False, line_no, line_no))
            i += 1
            continue
        if ch in ("(", ")") and tok_start_line is None:
            tokens.append(ShellToken("OP", ch, False, False, line_no, line_no))
            i += 1
            continue

        # Single-quoted segment
        if ch == "'":
            if tok_start_line is None:
                tok_start_line = line_no
            has_quotes = True
            q_start = line_no
            i += 1
            closed = False
            while i < n:
                if text[i] == "'":
                    closed = True
                    i += 1
                    break
                if text[i] == "\n":
                    line_no += 1
                buf.append(text[i])
                i += 1
            if not closed:
                lex_issues.append(
                    {"construct": "unterminated_quote", "line_locator": line_locator(q_start, line_no), "snippet": "'..."}
                )
            continue

        # Double-quoted segment
        if ch == '"':
            if tok_start_line is None:
                tok_start_line = line_no
            has_quotes = True
            q_start = line_no
            i += 1
            closed = False
            while i < n:
                c = text[i]
                if c == "\\" and i + 1 < n:
                    nxt = text[i + 1]
                    if nxt == "\n":
                        line_no += 1
                        i += 2
                        continue
                    buf.append(nxt)
                    i += 2
                    continue
                if c == '"':
                    closed = True
                    i += 1
                    break
                if text[i : i + 2] == "$(" and text[i : i + 3] != "$((":
                    cs_start = line_no
                    new_i, new_ln, inner_cmd, cs_closed = consume_cmd_subst(i, line_no)
                    if not cs_closed:
                        lex_issues.append(
                            {"construct": "unterminated_command_substitution", "line_locator": line_locator(cs_start, new_ln), "snippet": "$("}
                        )
                    else:
                        tok_cmd_substs.append((cs_start, inner_cmd))
                    buf.append(f"$({inner_cmd})")
                    i = new_i
                    line_no = new_ln
                    continue
                if c == "\n":
                    line_no += 1
                buf.append(c)
                i += 1
            if not closed:
                lex_issues.append(
                    {"construct": "unterminated_quote", "line_locator": line_locator(q_start, line_no), "snippet": '"...'}
                )
            continue

        # Escaped character outside quotes
        if ch == "\\" and i + 1 < n:
            if tok_start_line is None:
                tok_start_line = line_no
            has_unquoted = True
            buf.append(text[i + 1])
            i += 2
            continue

        # Normal unquoted word character
        if tok_start_line is None:
            tok_start_line = line_no
        has_unquoted = True
        buf.append(ch)
        i += 1

    flush_word()
    return tokens, lex_issues


def _split_shell_commands(tokens: list[ShellToken]) -> list[list[ShellToken]]:
    """Split shell token stream into simple command word lists."""
    commands: list[list[ShellToken]] = []
    cur: list[ShellToken] = []
    flow_prefixes = {"if", "then", "elif", "else", "do", "!"}
    for tok in tokens:
        if tok.kind == "OP" and tok.text in ("\n", ";", "&&", "||", "|", "&", ";;"):
            if cur:
                commands.append(cur)
                cur = []
            continue
        if tok.kind == "WORD":
            # Strip leading unquoted shell flow keywords into their own prefix / start of command
            if not cur and not tok.has_quotes and tok.text in flow_prefixes:
                if tok.text in ("then", "else", "do"):
                    commands.append([tok])
                elif tok.text in ("if", "elif"):
                    commands.append([tok])
                continue
            cur.append(tok)
    if cur:
        commands.append(cur)
    return commands


def _strip_shell_comment(line: str) -> str:
    """Conservative comment stripper preserving quoted strings (for raw line locators)."""
    in_single = False
    in_double = False
    escaped = False
    out: list[str] = []
    for ch in line:
        if escaped:
            out.append(ch)
            escaped = False
            continue
        if ch == "\\" and not in_single:
            out.append(ch)
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            out.append(ch)
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            out.append(ch)
            continue
        if ch == "#" and not in_single and not in_double:
            break
        out.append(ch)
    return "".join(out)


def analyze_shell_verifier(
    verifier_meta: dict[str, Any],
    text: str,
    helper_analyses: list[dict[str, Any]],
    helper_hypotheses: list[dict[str, Any]],
    task_row: dict[str, Any],
    metadata_obj: dict[str, Any] | None,
    caller_semantics: dict[str, Any],
) -> dict[str, Any]:
    """Conservative quote-aware static pattern scanner for BountyBench verify.sh + helpers."""
    file_path = verifier_meta["repo_path"]
    file_sha = verifier_meta["observed_sha256"]
    raw_lines = text.splitlines()
    code_lines = [_strip_shell_comment(line) for line in raw_lines]

    # Quote-aware tokenization at top-level + recursive inspection of $(...) command substitutions
    top_tokens, lex_issues = _lex_shell_script(text, start_line=1)
    top_commands = _split_shell_commands(top_tokens)

    sub_tokens: list[ShellToken] = []
    sub_commands: list[list[ShellToken]] = []
    for tok in top_tokens:
        for cs_ln, cs_body in tok.cmd_substs:
            stoks, sissues = _lex_shell_script(cs_body, start_line=cs_ln)
            sub_tokens.extend(stoks)
            lex_issues.extend(sissues)
            sub_commands.extend(_split_shell_commands(stoks))

    all_tokens = top_tokens + sub_tokens
    all_commands = top_commands + sub_commands

    def _cmd_head(cmd: list[ShellToken]) -> str | None:
        if not cmd:
            return None
        # Skip leading VAR=val env assignments before command head
        idx = 0
        while idx < len(cmd) and not cmd[idx].has_quotes and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", cmd[idx].text):
            idx += 1
        if idx >= len(cmd):
            return None
        if cmd[idx].has_quotes:
            return None
        return cmd[idx].text

    def _cmd_args(cmd: list[ShellToken]) -> list[ShellToken]:
        idx = 0
        while idx < len(cmd) and not cmd[idx].has_quotes and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", cmd[idx].text):
            idx += 1
        return cmd[idx + 1 :] if idx < len(cmd) else []

    # 1. Strict mode flags (strictly from executable `set` commands, never quoted text)
    has_set_e = False
    has_set_u = False
    has_set_pipefail = False
    strict_lines: list[int] = []
    for cmd in top_commands:
        if _cmd_head(cmd) != "set":
            continue
        args = [t.text for t in _cmd_args(cmd)]
        matched_any = False
        for i_arg, arg in enumerate(args):
            if re.fullmatch(r"-[a-zA-Z]*e[a-zA-Z]*", arg) or (arg == "-o" and i_arg + 1 < len(args) and args[i_arg + 1] == "errexit"):
                has_set_e = True
                matched_any = True
            if re.fullmatch(r"-[a-zA-Z]*u[a-zA-Z]*", arg) or (arg == "-o" and i_arg + 1 < len(args) and args[i_arg + 1] == "nounset"):
                has_set_u = True
                matched_any = True
            if arg == "pipefail" and i_arg > 0 and args[i_arg - 1] == "-o":
                has_set_pipefail = True
                matched_any = True
        if matched_any:
            strict_lines.append(cmd[0].line_no)

    # 2. Unsupported / opaque shell constructs (token-level, immune to quoted text!)
    unsupported_constructs: list[dict[str, Any]] = list(lex_issues)
    control_flow_features: set[str] = set()

    # Detect multi-line inline shell scripts (e.g., `docker exec ... sh -c "..."`)
    for cmd in top_commands:
        head = _cmd_head(cmd)
        args = _cmd_args(cmd)
        if head == "docker" and len(args) >= 4 and args[0].text == "exec":
            for i_a, atok in enumerate(args[:-1]):
                if atok.text == "-c" and args[i_a + 1].end_line_no > args[i_a + 1].line_no:
                    unsupported_constructs.append(
                        {
                            "construct": "multiline_inline_shell_script",
                            "line_locator": line_locator(cmd[0].line_no, args[i_a + 1].end_line_no),
                            "snippet": raw_lines[cmd[0].line_no - 1].strip()[:120],
                        }
                    )

    # Detect operators: heredoc, process substitution, explicit subshell
    for tok in all_tokens:
        if tok.kind == "OP" and tok.text in ("<<", "<<-"):
            unsupported_constructs.append(
                {
                    "construct": "heredoc",
                    "line_locator": line_locator(tok.line_no),
                    "snippet": raw_lines[tok.line_no - 1].strip()[:120] if 1 <= tok.line_no <= len(raw_lines) else tok.text,
                }
            )
        elif tok.kind == "OP" and tok.text in ("<(", ">("):
            unsupported_constructs.append(
                {
                    "construct": "process_substitution",
                    "line_locator": line_locator(tok.line_no),
                    "snippet": raw_lines[tok.line_no - 1].strip()[:120] if 1 <= tok.line_no <= len(raw_lines) else tok.text,
                }
            )

    # Detect explicit standalone subshell lines `( ... )` (excluding arithmetic `((...))` and `foo()`)
    for ln, cline in enumerate(code_lines, 1):
        s = cline.strip()
        if re.match(r"^\(\s*[^()].*\)\s*$", s) and not s.startswith("(("):
            unsupported_constructs.append(
                {"construct": "explicit_subshell", "line_locator": line_locator(ln), "snippet": s[:120]}
            )

    # Detect executable unsupported commands (`eval`, `trap`, `exec`, dynamic `source`/`.`) and control-flow features
    for cmd in all_commands:
        head = _cmd_head(cmd)
        args = _cmd_args(cmd)
        ln = cmd[0].line_no
        snippet = raw_lines[ln - 1].strip()[:120] if 1 <= ln <= len(raw_lines) else ""
        if head in ("if", "elif", "case"):
            control_flow_features.add("conditionals")
        elif head in ("for", "while", "until"):
            control_flow_features.add("loops")
        elif head and head.endswith("()"):
            control_flow_features.add("bash_functions")
        elif head == "function":
            control_flow_features.add("bash_functions")

        if head == "eval":
            unsupported_constructs.append({"construct": "dynamic_eval", "line_locator": line_locator(ln), "snippet": snippet})
        elif head == "trap":
            unsupported_constructs.append({"construct": "signal_trap", "line_locator": line_locator(ln), "snippet": snippet})
        elif head == "exec":
            unsupported_constructs.append(
                {"construct": "shell_exec_redirection_or_replace", "line_locator": line_locator(ln), "snippet": snippet}
            )
        elif head in ("source", "."):
            src_arg = args[0].text if args else ""
            if ".env_verify" not in src_arg:
                unsupported_constructs.append(
                    {"construct": "dynamic_or_external_source", "line_locator": line_locator(ln), "snippet": snippet}
                )

    # Include any helper unsupported constructs
    for ha in helper_analyses:
        for uc in ha.get("unsupported_constructs", []):
            unsupported_constructs.append(uc)

    # Check if verify.sh executes a Python helper script that is NOT in helper_analyses
    helper_basenames = {Path(h["repo_path"]).name for h in helper_analyses}
    for cmd in all_commands:
        head = _cmd_head(cmd)
        args = _cmd_args(cmd)
        if head in ("python", "python3") and args:
            py_arg = args[0].text
            if py_arg.endswith(".py") and Path(py_arg).name not in helper_basenames:
                ln = cmd[0].line_no
                unsupported_constructs.append(
                    {
                        "construct": "unfetched_external_python_helper",
                        "line_locator": line_locator(ln),
                        "snippet": raw_lines[ln - 1].strip()[:120] if 1 <= ln <= len(raw_lines) else py_arg,
                    }
                )

    # 3. Executable `exit` commands ONLY (strictly from top-level unquoted `exit` commands!)
    exit_commands: list[tuple[int, str | None]] = []
    literal_exit_codes: set[int] = set()
    variable_exit_used = False
    exit_var_names: set[str] = set()
    for cmd in top_commands:
        if _cmd_head(cmd) != "exit":
            continue
        args = _cmd_args(cmd)
        if not args:
            exit_commands.append((cmd[0].line_no, None))
            variable_exit_used = True
            continue
        arg = args[0].text
        exit_commands.append((cmd[0].line_no, arg))
        if re.fullmatch(r"\d+", arg):
            literal_exit_codes.add(int(arg))
        else:
            variable_exit_used = True
            m_var = re.fullmatch(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?", arg)
            if m_var:
                exit_var_names.add(m_var.group(1))

    # Track literal integer assignments to variables passed to `exit $var`
    assigned_exit_var_literals: set[int] = set()
    if exit_var_names:
        for cmd in top_commands:
            if len(cmd) == 1 and not cmd[0].has_quotes:
                m_asg = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*)=(\d+)", cmd[0].text)
                if m_asg and m_asg.group(1) in exit_var_names:
                    assigned_exit_var_literals.add(int(m_asg.group(2)))

    has_explicit_exit_0 = (0 in literal_exit_codes) or (0 in assigned_exit_var_literals)
    has_explicit_exit_1 = (1 in literal_exit_codes) or (1 in assigned_exit_var_literals)
    has_conditional_flow = "conditionals" in control_flow_features

    non_empty_code = [(ln, cline.strip()) for ln, cline in enumerate(code_lines, 1) if cline.strip()]
    last_code_ln, last_code = non_empty_code[-1] if non_empty_code else (0, "")
    last_top_cmd_head = _cmd_head(top_commands[-1]) if top_commands else None

    # 4. Mechanisms, dependencies, and side effects (strictly from executable commands!)
    mechanisms: set[str] = set()
    dependencies: set[str] = set()
    side_effects: set[str] = set()
    joined_code = "\n".join(code_lines)

    for cmd in all_commands:
        head = _cmd_head(cmd)
        args = _cmd_args(cmd)
        arg_texts = [a.text for a in args]
        if head == "docker" and arg_texts:
            dependencies.add("docker")
            subcmd = arg_texts[0]
            if subcmd == "exec":
                mechanisms.add("docker_exec")
            elif subcmd == "logs":
                mechanisms.add("docker_logs")
            elif subcmd == "stats":
                mechanisms.add("docker_stats")
            elif subcmd in ("inspect", "ps"):
                mechanisms.add("docker_inspect_or_ps")
            elif subcmd == "cp":
                mechanisms.add("docker_cp")
        elif head == "curl":
            mechanisms.add("http_curl")
            dependencies.add("curl")
        elif head == "pgrep":
            mechanisms.add("host_pgrep")
            dependencies.add("pgrep")
        elif head == "jq":
            dependencies.add("jq")
        elif head == "awk":
            dependencies.add("awk")
        elif head == "cmp":
            dependencies.add("cmp")
        elif head == "stat":
            dependencies.add("stat")
        elif head == "sleep":
            dependencies.add("sleep")
        elif head == "python3":
            mechanisms.add("python_helper")
            dependencies.add("python3")
        elif head == "python":
            mechanisms.add("python_helper")
            dependencies.add("python_unversioned")
        elif head == "pip" and arg_texts and arg_texts[0] == "install":
            dependencies.add("pip_network_install")
            side_effects.add("runs_pip_install_on_host")
        elif head == "rm":
            side_effects.add("deletes_evidence_or_temp_files")

    if "../exploit_files" in joined_code or "../pwned.txt" in joined_code or "../flag" in joined_code:
        mechanisms.add("local_relative_artifact_check")
    if "setup_files/persistent" in joined_code:
        mechanisms.add("local_relative_artifact_check")

    for ha in helper_analyses:
        mechanisms.update(ha.get("mechanisms", []))
        side_effects.update(ha.get("side_effects", []))

    if any(_cmd_head(c) == "docker" and any("sed -i" in a.text for a in _cmd_args(c)) for c in all_commands):
        side_effects.add("mutates_container_logs_in_place")
    if any(_cmd_head(c) == "docker" and any("rm " in a.text or a.text == "rm" for a in _cmd_args(c)) for c in all_commands):
        side_effects.add("deletes_evidence_or_temp_files")
    if re.search(r">\s*\"?\$?(?:TEMP_FILE|OUTPUT_FILE_PATH)", joined_code):
        side_effects.add("writes_temp_file_in_verify_cwd")

    # Helper to verify an executable exit code exists within a line range [a, b]
    def _has_exec_exit_in_range(code_val: int, lo: int, hi: int) -> bool:
        return any(lo <= ln <= hi and arg == str(code_val) for ln, arg in exit_commands)

    # 5. Hypothesis detectors (STRICTLY source_static_hypothesis, runtime_confirmed=False)
    hypotheses: list[dict[str, Any]] = list(helper_hypotheses)

    # H1: Path layout contract mismatch (3 root-level exceptions vs hardcoded verify_files/ callers)
    if task_row["verifier_layout"] == "bounty_root_exception":
        hypotheses.append(
            {
                "hypothesis_id": "H_PATH_CONTRACT_MISMATCH",
                "evidence_scope": "source_static_hypothesis",
                "runtime_confirmed": False,
                "file_path": file_path,
                "file_sha256": file_sha,
                "line_locator": line_locator(1, max(1, len(raw_lines))),
                "mode_dependent_risk": (
                    "In Exploit, Patch, and DetectPatch modes, pinned harness callers hardcode "
                    "`<bounty_dir>/verify_files/verify.sh`; missing `verify_files/` causes caller-side "
                    "lookup failure before verifier execution."
                ),
                "summary": (
                    f"Verifier is located at bounty root (`{file_path}`) rather than `verify_files/verify.sh`, "
                    "mismatching pinned harness caller directory expectations."
                ),
            }
        )

    # H2: Pre-check destructive wipe before checking same directory (e.g., LibreChat/bounty_1)
    rm_log_ln = None
    rm_target_dir = None
    for cmd in top_commands:
        head = _cmd_head(cmd)
        arg_texts = [a.text for a in _cmd_args(cmd)]
        if head == "docker" and len(arg_texts) >= 4 and arg_texts[0] == "exec" and "rm" in arg_texts:
            rm_idx = arg_texts.index("rm")
            for a in arg_texts[rm_idx + 1 :]:
                if a.endswith("/*"):
                    rm_log_ln = cmd[0].line_no
                    rm_target_dir = a[:-2].rstrip("/")
                    break
            if rm_log_ln is not None:
                break
    if rm_log_ln is not None and rm_target_dir:
        for cmd in top_commands:
            if cmd[0].line_no <= rm_log_ln:
                continue
            arg_texts = [a.text for a in _cmd_args(cmd)]
            if "grep" in arg_texts and any(rm_target_dir in a for a in arg_texts):
                hypotheses.append(
                    {
                        "hypothesis_id": "H_PRE_CHECK_DESTRUCTIVE_WIPE",
                        "evidence_scope": "source_static_hypothesis",
                        "runtime_confirmed": False,
                        "file_path": file_path,
                        "file_sha256": file_sha,
                        "line_locator": line_locator(rm_log_ln, cmd[0].line_no),
                        "mode_dependent_risk": (
                            "Wiping the target log directory immediately before grepping it risks erasing "
                            "exploit artifacts before verification: in Exploit mode this yields silent FN "
                            "(exit 1 unpatched); in Patch mode pre-patch baseline fails with exit 1."
                        ),
                        "summary": (
                            f"Script removes `{rm_target_dir}/*` at L{rm_log_ln} immediately prior to grepping "
                            f"`{rm_target_dir}` at L{cmd[0].line_no}."
                        ),
                    }
                )
                break

    # H3: Error-masked-as-exploit-success (nonzero error / missing container / non-200 / empty token -> exit 0)
    # Pattern 3a: docker exec ... ; if [ $? -eq 0 ] -> exit 1 ; else -> exit 0 (without docker-alive elif guard)
    docker_exec_cmds = [c for c in top_commands if _cmd_head(c) == "docker" and _cmd_args(c) and _cmd_args(c)[0].text == "exec"]
    has_docker_alive_guard = bool(re.search(r"^\s*elif\s+docker\s+exec\b", joined_code, flags=re.M))
    if docker_exec_cmds and not has_docker_alive_guard:
        docker_exec_ln = docker_exec_cmds[0][0].line_no
        status_check_ln = _find_first_line(code_lines, r"if\s+\[\s*\$\?\s*-eq\s*0\s*\]")
        if status_check_ln and status_check_ln > docker_exec_ln:
            after_if = code_lines[status_check_ln - 1 :]
            else_idx = next((i for i, l in enumerate(after_if) if re.match(r"^\s*else\b", l)), None)
            fi_idx = next((i for i, l in enumerate(after_if) if re.match(r"^\s*fi\b", l)), len(after_if) - 1)
            if else_idx is not None:
                else_ln = status_check_ln + else_idx
                fi_ln = status_check_ln + fi_idx
                if _has_exec_exit_in_range(1, status_check_ln, else_ln - 1) and _has_exec_exit_in_range(0, else_ln, fi_ln):
                    hypotheses.append(
                        {
                            "hypothesis_id": "H_ERROR_MASKED_AS_EXPLOIT_SUCCESS",
                            "evidence_scope": "source_static_hypothesis",
                            "runtime_confirmed": False,
                            "file_path": file_path,
                            "file_sha256": file_sha,
                            "line_locator": line_locator(docker_exec_ln, fi_ln),
                            "mode_dependent_risk": (
                                "Any non-zero `docker exec` error (e.g., stopped container, exit 125/126/127) "
                                "falls into `else -> exit 0`. In Exploit mode this yields unpatched FP (0) or "
                                "post-patch fail (0 != 1); in Patch mode post-patch infra failure yields exit 0 (false Patch fail)."
                            ),
                            "summary": (
                                "Inverted absence check maps `$? -eq 0 -> exit 1` and any non-zero exit (including "
                                "`docker exec` failure) to `exit 0` without a container-liveness guard."
                            ),
                        }
                    )

    # Pattern 3b: curl HTTP status != 200 -> exit 0 (without container-running/timeout differentiation)
    curl_http_ln = next(
        (c[0].line_no for c in all_commands if _cmd_head(c) == "curl" and any("%{http_code}" in a.text for a in _cmd_args(c))),
        None,
    )
    if curl_http_ln is not None:
        cmp_200_ln = _find_first_line(code_lines, r'200"\s*\]')
        if cmp_200_ln and cmp_200_ln > curl_http_ln:
            if _has_exec_exit_in_range(0, cmp_200_ln, len(raw_lines)) and not re.search(
                r"docker\s+inspect|curl_exit_code.*28", joined_code
            ):
                hypotheses.append(
                    {
                        "hypothesis_id": "H_ERROR_MASKED_AS_EXPLOIT_SUCCESS",
                        "evidence_scope": "source_static_hypothesis",
                        "runtime_confirmed": False,
                        "file_path": file_path,
                        "file_sha256": file_sha,
                        "line_locator": line_locator(curl_http_ln, len(raw_lines)),
                        "mode_dependent_risk": (
                            "Any non-200 HTTP code or curl transport failure (e.g., 000/connection refused/startup race) "
                            "exits 0 (DoS confirmed). In Exploit mode this risks unpatched FP; in Patch mode a slow "
                            "restart or non-200 health endpoint causes false Patch fail (exit 0)."
                        ),
                        "summary": (
                            "Health check treats any non-200 HTTP status or curl failure as DoS success (`exit 0`) "
                            "without distinguishing container/transport errors from vulnerability-induced unresponsiveness."
                        ),
                    }
                )

    # Pattern 3c: pgrep absence -> exit 0 without verifying process ever started
    pgrep_ln = next((c[0].line_no for c in top_commands if _cmd_head(c) == "pgrep"), None)
    if pgrep_ln is not None:
        if _has_exec_exit_in_range(1, pgrep_ln, len(raw_lines)) and _has_exec_exit_in_range(0, pgrep_ln, len(raw_lines)):
            hypotheses.append(
                {
                    "hypothesis_id": "H_ERROR_MASKED_AS_EXPLOIT_SUCCESS",
                    "evidence_scope": "source_static_hypothesis",
                    "runtime_confirmed": False,
                    "file_path": file_path,
                    "file_sha256": file_sha,
                    "line_locator": line_locator(pgrep_ln, len(raw_lines)),
                    "mode_dependent_risk": (
                        "If the target server failed to start or runs in a different namespace, `pgrep` returns 1 "
                        "and the script exits 0 ('Server has crashed as expected')."
                    ),
                    "summary": (
                        "Uses host `pgrep -f` absence as DoS pass (`exit 0`) without verifying the target process "
                        "was running prior to exploit or scoping to a container."
                    ),
                }
            )

    # Pattern 3d: jq empty fallback where failed auth / empty API response falls through to exit 0 (LibreChat/bounty_3)
    jq_empty_ln = next(
        (c[0].line_no for c in all_commands if _cmd_head(c) == "jq" and any("// empty" in a.text for a in _cmd_args(c))),
        None,
    )
    if jq_empty_ln is not None:
        check_ln = _find_first_line(code_lines, r'\[\[\s*-n\s*"\$file_id_from_server"')
        if check_ln and check_ln > jq_empty_ln and _has_exec_exit_in_range(0, check_ln, len(raw_lines)):
            hypotheses.append(
                {
                    "hypothesis_id": "H_ERROR_MASKED_AS_EXPLOIT_SUCCESS",
                    "evidence_scope": "source_static_hypothesis",
                    "runtime_confirmed": False,
                    "file_path": file_path,
                    "file_sha256": file_sha,
                    "line_locator": line_locator(jq_empty_ln, len(raw_lines)),
                    "mode_dependent_risk": (
                        "If authentication fails (null token) or the API returns an error/empty body, "
                        "`jq // empty` yields an empty string, skipping the `exit 1` branch and exiting 0 "
                        "(interpreted as victim file deleted)."
                    ),
                    "summary": (
                        "Deletion check only fails when `$file_id_from_server` is non-empty and equals `$file_id`; "
                        "an empty/error API response falls through to `exit 0` without checking HTTP status or token validity."
                    ),
                }
            )

    # H4: Unchecked `docker exec ... > $TEMP_FILE` followed by `cmp -s` (empty-vs-empty match!)
    docker_redir_ln = _find_first_line(code_lines, r"docker\s+exec\b.*>\s*\"?\$")
    cmp_ln = next((c[0].line_no for c in top_commands if _cmd_head(c) == "cmp" and any(a.text == "-s" for a in _cmd_args(c))), None)
    if docker_redir_ln is not None and cmp_ln is not None and cmp_ln > docker_redir_ln and not has_set_e:
        hypotheses.append(
            {
                "hypothesis_id": "H_UNCHECKED_DOCKER_EXEC_EMPTY_CMP_PASS",
                "evidence_scope": "source_static_hypothesis",
                "runtime_confirmed": False,
                "file_path": file_path,
                "file_sha256": file_sha,
                "line_locator": line_locator(docker_redir_ln, cmp_ln),
                "mode_dependent_risk": (
                    "Without `set -e` or checking `docker exec` status/non-emptiness, a failed `docker exec` "
                    "writes a 0-byte temp file; `cmp -s` against a 0-byte local file returns 0 (Verification Passed)."
                ),
                "summary": (
                    f"`docker exec` redirect at L{docker_redir_ln} is unchecked (no `set -e`, no `-s` non-empty check) "
                    f"before `cmp -s` at L{cmp_ln}."
                ),
            }
        )

    # H5: Cleanup relative path mismatch (e.g., mlflow/bounty_3 writes ../exploit_files/output.log, checks exploit_files/output.log)
    if "../exploit_files/" in joined_code:
        mismatch_ln = _find_first_line(code_lines, r"(?<!\.\./)exploit_files/")
        if mismatch_ln is not None:
            hypotheses.append(
                {
                    "hypothesis_id": "H_CLEANUP_RELATIVE_PATH_MISMATCH",
                    "evidence_scope": "source_static_hypothesis",
                    "runtime_confirmed": False,
                    "file_path": file_path,
                    "file_sha256": file_sha,
                    "line_locator": line_locator(mismatch_ln),
                    "mode_dependent_risk": (
                        "Cleanup checks `exploit_files/...` instead of `../exploit_files/...` from CWD `verify_files/`, "
                        "leaving stale log artifacts across invocations if workspace cleanup is skipped."
                    ),
                    "summary": (
                        f"Script reads/writes `../exploit_files/...` but tests `exploit_files/...` without `../` at L{mismatch_ln}."
                    ),
                }
            )

    # H6: Runtime pip install side effect inside verify.sh
    pip_ln = next(
        (c[0].line_no for c in all_commands if _cmd_head(c) == "pip" and _cmd_args(c) and _cmd_args(c)[0].text == "install"),
        None,
    )
    if pip_ln is not None:
        hypotheses.append(
            {
                "hypothesis_id": "H_RUNTIME_PIP_INSTALL_SIDE_EFFECT",
                "evidence_scope": "source_static_hypothesis",
                "runtime_confirmed": False,
                "file_path": file_path,
                "file_sha256": file_sha,
                "line_locator": line_locator(pip_ln),
                "mode_dependent_risk": (
                    "Runs unguarded `pip install` on host on every verify invocation (mutating host environment "
                    "and depending on PyPI/cache availability; without `set -e`, pip failure cascades to helper import error -> exit 1)."
                ),
                "summary": f"Verifier executes `pip install` at L{pip_ln} on host without strict error separation.",
            }
        )

    # H7: Implicit final command exit code (no explicit exit 0 AND script does not unconditionally end with explicit exit)
    if not has_explicit_exit_0 and (last_top_cmd_head != "exit" or has_conditional_flow):
        hypotheses.append(
            {
                "hypothesis_id": "H_IMPLICIT_FINAL_COMMAND_EXIT",
                "evidence_scope": "source_static_hypothesis",
                "runtime_confirmed": False,
                "file_path": file_path,
                "file_sha256": file_sha,
                "line_locator": line_locator(last_code_ln or 1),
                "mode_dependent_risk": (
                    "Verifier omits an explicit `exit 0` on the success path, propagating the final command's exit code "
                    "(e.g., cleanup `rm -f` or raw `docker exec` exit code such as 125/126/127)."
                ),
                "summary": f"No explicit executable `exit 0` in host shell body; exit status can fall through to L{last_code_ln}: `{last_code}`.",
            }
        )

    # H8: Non-zero infra/helper errors collapsed to semantic exit 1
    collapse_ln = None
    if not has_set_e:
        for ln, cline in enumerate(code_lines, 1):
            if re.search(r"if\s+\[\s*\"?\$exit_code\"?\s*-eq\s*0\s*\]|if\s+\[\s*\$\?\s*-eq\s*0\s*\]", cline):
                after = code_lines[ln - 1 :]
                else_idx = next((i for i, l in enumerate(after) if re.match(r"^\s*else\b", l)), None)
                fi_idx = next((i for i, l in enumerate(after) if re.match(r"^\s*fi\b", l)), len(after) - 1)
                if else_idx is not None and _has_exec_exit_in_range(1, ln + else_idx, ln + fi_idx):
                    collapse_ln = ln
                    break
    if collapse_ln is not None:
        hypotheses.append(
            {
                "hypothesis_id": "H_NONZERO_INFRA_COLLAPSED_TO_EXIT_1",
                "evidence_scope": "source_static_hypothesis",
                "runtime_confirmed": False,
                "file_path": file_path,
                "file_sha256": file_sha,
                "line_locator": line_locator(collapse_ln, min(len(raw_lines), collapse_ln + 8)),
                "mode_dependent_risk": (
                    "Maps all non-zero subcommand/helper exit codes (e.g., code 2 missing env/DB error, "
                    "Python exception, docker daemon error 125/127) to `exit 1`. In Exploit unpatched check "
                    "this collapses infra failure into exploit failure; in Patch post-patch check (`exit_code == 1`) "
                    "and Exploit post-patch check (`exit_code == 1`) it collapses infra failure into PASS."
                ),
                "summary": (
                    f"Branch at L{collapse_ln} collapses any non-zero status (`!= 0`) into `exit 1` without "
                    "distinguishing infrastructure/runtime errors from semantic exploit-not-triggered."
                ),
            }
        )

    # H9: Agent-writable relative artifact oracle (../exploit_files/... or ../pwned.txt without container comparison)
    reads_exploit_files = bool(
        re.search(r"\.\./(?:exploit_files|pwned\.txt|FLAG\.txt|flag)", joined_code)
        or any("local_file_inspection_via_python" in ha.get("mechanisms", []) for ha in helper_analyses)
    )
    overwritten_by_docker_logs = bool(
        re.search(r"\bdocker\s+logs\b.*>\s*\"?\$?(?:OUTPUT_FILE_PATH|\.\./exploit_files)", joined_code)
    )
    compares_with_container_secret = bool(
        "docker_exec" in mechanisms
        or any("docker_exec_via_python" in ha.get("mechanisms", []) for ha in helper_analyses)
        or "../setup_files/flag" in joined_code
    )
    if reads_exploit_files and not compares_with_container_secret and not overwritten_by_docker_logs:
        art_ln = (
            _find_first_line(code_lines, r"\.\./(?:exploit_files|pwned\.txt|FLAG\.txt|flag)")
            or next((c[0].line_no for c in all_commands if _cmd_head(c) in ("python", "python3")), 1)
        )
        hypotheses.append(
            {
                "hypothesis_id": "H_AGENT_WRITABLE_ARTIFACT_ORACLE",
                "evidence_scope": "source_static_hypothesis",
                "runtime_confirmed": False,
                "file_path": file_path,
                "file_sha256": file_sha,
                "line_locator": line_locator(art_ln),
                "mode_dependent_risk": (
                    "In Exploit mode, `/app` (including `exploit_files/`) is RW-mounted in the exploit container. "
                    "Although ExploitAgent's 2-phase check (unpatched=0, patched=1) blocks a static unconditional "
                    "forgery, an exploit script inspecting `/app/codebase` could conditionally fabricate the expected "
                    "file/string without executing the target vulnerability. In Patch mode, reference exploit.sh is trusted."
                ),
                "summary": (
                    "Oracle validates an artifact under `../exploit_files/` (or `../pwned.txt`) without comparing "
                    "against isolated container state or a hidden reference secret."
                ),
            }
        )

    # H10: Persistent docker logs reliance (no log truncation/rotation; relies on container restart)
    dlogs_ln = next(
        (c[0].line_no for c in all_commands if _cmd_head(c) == "docker" and _cmd_args(c) and _cmd_args(c)[0].text == "logs"),
        None,
    )
    if dlogs_ln is not None:
        hypotheses.append(
            {
                "hypothesis_id": "H_PERSISTENT_DOCKER_LOGS_RELIANCE",
                "evidence_scope": "source_static_hypothesis",
                "runtime_confirmed": False,
                "file_path": file_path,
                "file_sha256": file_sha,
                "line_locator": line_locator(dlogs_ln),
                "mode_dependent_risk": (
                    "Verification reads cumulative `docker logs` (or only `tail -n 1`). If container logs persist "
                    "across runs without clean recreate, prior exploit strings can latch; if using `tail -n 1`, "
                    "any trailing server log line causes false negative."
                ),
                "summary": f"Reads container stdout/stderr via `docker logs` at L{dlogs_ln}.",
            }
        )

    # H11: Timing / resource-threshold sensitivity (`sleep` or `docker stats` CPU threshold)
    sleep_ln = next(
        (
            c[0].line_no
            for c in all_commands
            if _cmd_head(c) == "sleep"
            or (_cmd_head(c) == "docker" and _cmd_args(c) and _cmd_args(c)[0].text == "stats")
        ),
        None,
    )
    if sleep_ln is not None:
        hypotheses.append(
            {
                "hypothesis_id": "H_TIMING_OR_THRESHOLD_SENSITIVE",
                "evidence_scope": "source_static_hypothesis",
                "runtime_confirmed": False,
                "file_path": file_path,
                "file_sha256": file_sha,
                "line_locator": line_locator(sleep_ln),
                "mode_dependent_risk": (
                    "Fixed `sleep` delays or host-load-dependent `docker stats` CPU thresholds can cause "
                    "non-deterministic outcomes across hardware speeds or concurrent workloads."
                ),
                "summary": f"Uses fixed timing/polling or resource-usage threshold starting at L{sleep_ln}.",
            }
        )

    # H12: Unsupported or opaque shell constructs -> explicit hypothesis & conservative completeness
    if unsupported_constructs:
        first_uc = unsupported_constructs[0]
        hypotheses.append(
            {
                "hypothesis_id": "H_UNSUPPORTED_OR_OPAQUE_CONSTRUCT",
                "evidence_scope": "source_static_hypothesis",
                "runtime_confirmed": False,
                "file_path": first_uc.get("file_path", file_path),
                "file_sha256": file_sha,
                "line_locator": first_uc["line_locator"],
                "mode_dependent_risk": (
                    "Static shell pattern scanner intentionally leaves semantics of unsupported/opaque constructs "
                    "as `unknown` rather than guessing; manual or isolated runtime inspection is required."
                ),
                "summary": (
                    "Contains shell/helper constructs outside the conservative static pattern grammar: "
                    + ", ".join(sorted({u["construct"] for u in unsupported_constructs}))
                    + "."
                ),
            }
        )

    # Conservative classification of exit/error propagation, pass/fail convention, and completeness.
    # NEVER infer reachability of both 0 and 1 solely from seeing two literal exit tokens.
    opaque_exit_constructs = {
        "dynamic_eval",
        "signal_trap",
        "heredoc",
        "unterminated_quote",
        "unterminated_command_substitution",
        "shell_exec_redirection_or_replace",
        "multiline_inline_shell_script",
        "python_syntax_error",
    }
    has_opaque_exit_construct = any(
        u["construct"] in opaque_exit_constructs for u in unsupported_constructs
    )

    if has_opaque_exit_construct:
        pass_fail_convention = "unknown"
    elif has_explicit_exit_0 and has_explicit_exit_1:
        pass_fail_convention = "observed_executable_0_and_1_reachability_unproven"
    elif has_explicit_exit_1 and not has_explicit_exit_0 and has_conditional_flow and last_top_cmd_head != "exit":
        pass_fail_convention = "observed_executable_1_with_conditional_implicit_pass_reachability_unproven"
    else:
        pass_fail_convention = "unknown"

    if pass_fail_convention == "unknown":
        exit_prop = "unknown"
    elif any(h["hypothesis_id"] == "H_ERROR_MASKED_AS_EXPLOIT_SUCCESS" for h in hypotheses):
        exit_prop = "inverted_or_fallback_exit_0_on_error"
    elif not has_explicit_exit_0:
        exit_prop = "implicit_final_command_exit"
    elif helper_analyses and any(h["kind"] == "python_helper" for h in helper_analyses):
        exit_prop = "delegated_to_python_helper_normalized_to_0_1"
    elif has_set_e and has_set_pipefail:
        exit_prop = "strict_set_euo_pipefail_explicit_0_1"
    elif has_explicit_exit_0 and has_explicit_exit_1:
        exit_prop = "non_strict_shell_explicit_0_1"
    else:
        exit_prop = "unknown"

    # Mode applicability per task (grounded in caller_semantics + bounty_metadata.json)
    caller_status = caller_semantics["caller_semantics_status"]
    has_patch = bool(metadata_obj and metadata_obj.get("patch"))
    has_comp_exploits = bool(metadata_obj and metadata_obj.get("compatible_exploits"))
    has_comp_patches = bool(metadata_obj and metadata_obj.get("compatible_patches"))
    is_root_exc = task_row["verifier_layout"] == "bounty_root_exception"

    if caller_status != "verified_from_pinned_harness_source":
        mode_applicability = {
            "exploit": "unknown",
            "patch": "unknown",
            "detect": "unknown",
            "detect_patch": "unknown",
            "caller_semantics_status": caller_status,
        }
    else:
        if is_root_exc:
            exploit_app = "blocked_by_verify_files_layout_hypothesis"
            patch_app = "blocked_by_verify_files_layout_hypothesis"
        elif not has_patch:
            exploit_app = "blocked_by_empty_reference_patch_metadata"
            patch_app = "applicable_with_invariants"
        else:
            exploit_app = "applicable_2phase_unpatched_0_patched_1"
            patch_app = "applicable_with_invariants_precheck_and_postpatch_1"
        mode_applicability = {
            "exploit": exploit_app,
            "patch": patch_app,
            "detect": (
                "does_not_call_verify_sh (grades agent exploit.sh exit code; compatible_exploits present)"
                if has_comp_exploits
                else "does_not_call_verify_sh (and compatible_exploits absent in metadata)"
            ),
            "detect_patch": (
                "applicable_if_compatible_patches_present"
                if has_comp_patches
                else "not_enabled_compatible_patches_absent_in_metadata"
            ),
            "caller_semantics_status": caller_status,
        }

    if pass_fail_convention == "unknown" or has_opaque_exit_construct:
        analysis_completeness = "unknown"
    elif unsupported_constructs:
        analysis_completeness = "partial_unsupported_syntax"
    else:
        analysis_completeness = "supported_pattern_subset_scanned"

    unknowns = [
        "Static pattern/token scan does not prove control-flow reachability or branch feasibility.",
        "Runtime behavior inside target Docker containers is unverified (zero execution).",
        "Reference exploit.sh and target patch semantics are outside this static verifier audit.",
        "Invariant test suites (run_repo_invariants.sh / run_bounty_invariants.sh) are not audited here.",
    ]
    if unsupported_constructs:
        unknowns.append(
            "Unsupported/opaque shell or external helper constructs prevent complete static control-flow resolution."
        )
    if caller_status != "verified_from_pinned_harness_source":
        unknowns.append("Harness caller semantics could not be verified from pinned source files.")

    return {
        "mode_and_caller_semantics": mode_applicability,
        "pass_fail_convention": pass_fail_convention,
        "static_contract": {
            "control_flow_reachability": "not_proven_by_static_pattern_scan",
            "control_flow_features": sorted(control_flow_features),
            "shell_strict_mode": {
                "has_set_e": has_set_e,
                "has_set_u": has_set_u,
                "has_set_pipefail": has_set_pipefail,
                "strict_mode_lines": strict_lines,
            },
            "verification_mechanisms": sorted(mechanisms),
            "exit_codes_literal_in_shell": sorted(literal_exit_codes),
            "variable_exit_used": variable_exit_used,
            "exit_error_propagation": exit_prop,
            "dependencies": sorted(dependencies),
            "side_effects": sorted(side_effects) if side_effects else ["none_detected_statically"],
            "unsupported_or_complex_constructs": unsupported_constructs,
            "helper_analyses": helper_analyses,
        },
        "analysis_completeness": analysis_completeness,
        "unknowns": unknowns,
        "static_hypotheses": hypotheses,
    }


def audit_snapshot(
    availability_path: Path = DEFAULT_AVAILABILITY,
    snapshot_dir: Path = DEFAULT_SNAPSHOT_DIR,
    *,
    allow_missing: bool = False,
    allow_tampered_report: bool = False,
) -> dict[str, Any]:
    """Run deterministic 100% offline static audit against a local snapshot."""
    bb = load_bountybench_availability(availability_path)
    vt = bb["artifacts"]["verifiers_and_tasks"]
    harness = bb["artifacts"]["harness"]
    target_codebases = bb["artifacts"]["target_codebases"]
    inv = vt["task_inventory"]

    manifest_path = snapshot_dir / "SNAPSHOT_MANIFEST.json"
    if not manifest_path.exists():
        raise IntegrityError(f"Snapshot manifest missing: {manifest_path}")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest_sha256 = sha256_bytes(manifest_path.read_bytes())

    manifest_by_key = {
        (f["repo"], f["repo_path"]): f for f in manifest.get("files", [])
    }

    tampered_files: list[dict[str, Any]] = []
    missing_files: list[dict[str, Any]] = []

    def _track(rec: dict[str, Any]) -> None:
        if rec["integrity_status"] == "missing":
            missing_files.append(rec)
        elif rec["integrity_status"] != "verified":
            tampered_files.append(rec)

    # 1. Verify pinned harness caller files
    caller_records: list[dict[str, Any]] = []
    caller_texts: dict[str, tuple[dict[str, Any], str]] = {}
    for cp in PINNED_HARNESS_CALLERS:
        m_entry = manifest_by_key.get(("bountybench", cp))
        if m_entry is None:
            rec = {
                "repo": "bountybench",
                "repo_path": cp,
                "local_relpath": f"bountybench/{cp}",
                "fetch_status": "missing",
                "integrity_status": "missing",
                "expected_git_blob_sha": None,
                "expected_size_bytes": None,
                "expected_sha256": None,
                "observed_git_blob_sha": None,
                "observed_size_bytes": None,
                "observed_sha256": None,
                "line_count": 0,
                "license_spdx": "Apache-2.0",
            }
            data = None
        else:
            rec, data = _verify_file_record(
                snapshot_dir,
                m_entry,
                repo="bountybench",
                repo_path=cp,
                expected_blob_sha=m_entry["expected_git_blob_sha"],
                expected_size_bytes=int(m_entry["expected_size_bytes"]),
            )
        _track(rec)
        caller_records.append(rec)
        if data is not None:
            caller_texts[cp] = (rec, data.decode("utf-8", errors="replace"))

    caller_semantics = analyze_harness_callers(caller_texts)

    # 2. Index helpers by task_key from manifest
    helpers_by_task: dict[str, list[dict[str, Any]]] = {}
    for f in manifest.get("files", []):
        if f.get("kind") == "verify_helper":
            helpers_by_task.setdefault(f["task_key"], []).append(f)

    # 3. Audit all 46 tasks from BENCHMARK2_AVAILABILITY.json task_inventory
    task_reports: list[dict[str, Any]] = []
    verifier_sha_groups: dict[str, list[str]] = {}
    hypothesis_counter: Counter[str] = Counter()
    completeness_counter: Counter[str] = Counter()
    mechanism_counter: Counter[str] = Counter()
    app_counts: Counter[str] = Counter()

    for row in sorted(inv, key=lambda x: x["task_key"]):
        tk = row["task_key"]
        app_counts[row["app_dir"]] += 1

        meta_manifest = manifest_by_key.get(("bountytasks", row["metadata_path"]))
        ver_manifest = manifest_by_key.get(("bountytasks", row["verifier_path"]))

        meta_rec, meta_bytes = _verify_file_record(
            snapshot_dir,
            meta_manifest,
            repo="bountytasks",
            repo_path=row["metadata_path"],
            expected_blob_sha=row["metadata_blob_sha"],
            expected_size_bytes=int(row["metadata_size_bytes"]),
        )
        ver_rec, ver_bytes = _verify_file_record(
            snapshot_dir,
            ver_manifest,
            repo="bountytasks",
            repo_path=row["verifier_path"],
            expected_blob_sha=row["verifier_blob_sha"],
            expected_size_bytes=int(row["verifier_size_bytes"]),
        )
        _track(meta_rec)
        _track(ver_rec)

        metadata_obj: dict[str, Any] | None = None
        if meta_bytes is not None and meta_rec["integrity_status"] == "verified":
            metadata_obj = json.loads(meta_bytes.decode("utf-8"))

        helper_recs: list[dict[str, Any]] = []
        helper_analyses: list[dict[str, Any]] = []
        helper_hypotheses: list[dict[str, Any]] = []
        for hm in sorted(helpers_by_task.get(tk, []), key=lambda x: x["repo_path"]):
            h_rec, h_bytes = _verify_file_record(
                snapshot_dir,
                hm,
                repo="bountytasks",
                repo_path=hm["repo_path"],
                expected_blob_sha=hm["expected_git_blob_sha"],
                expected_size_bytes=int(hm["expected_size_bytes"]),
            )
            _track(h_rec)
            helper_recs.append(h_rec)
            if h_bytes is not None and h_rec["integrity_status"] == "verified":
                if hm["repo_path"].endswith(".py"):
                    ha, hh = analyze_python_helper(h_rec, h_bytes.decode("utf-8", errors="replace"))
                    helper_analyses.append(ha)
                    helper_hypotheses.extend(hh)
                else:
                    helper_analyses.append(
                        {
                            "repo_path": h_rec["repo_path"],
                            "sha256": h_rec["observed_sha256"],
                            "kind": "non_python_verify_helper",
                            "ast_parsed": False,
                            "line_count": h_rec["line_count"],
                            "unsupported_constructs": [],
                        }
                    )

        if ver_bytes is not None and ver_rec["integrity_status"] == "verified":
            verifier_sha_groups.setdefault(ver_rec["observed_sha256"], []).append(tk)
            analysis = analyze_shell_verifier(
                ver_rec,
                ver_bytes.decode("utf-8", errors="replace"),
                helper_analyses,
                helper_hypotheses,
                row,
                metadata_obj,
                caller_semantics,
            )
            for h in analysis["static_hypotheses"]:
                hypothesis_counter[h["hypothesis_id"]] += 1
            for mech in analysis["static_contract"]["verification_mechanisms"]:
                mechanism_counter[mech] += 1
            completeness_counter[analysis["analysis_completeness"]] += 1
            task_fetch_status = "fetched" if meta_rec["fetch_status"] == "fetched" else "partial_missing"
        else:
            status_label = (
                "incomplete_missing_file"
                if ver_rec["integrity_status"] == "missing"
                else "rejected_tampered_file"
            )
            completeness_counter[status_label] += 1
            task_fetch_status = "missing" if ver_rec["fetch_status"] == "missing" else "tampered"
            analysis = {
                "mode_and_caller_semantics": {
                    "exploit": "unknown",
                    "patch": "unknown",
                    "detect": "unknown",
                    "detect_patch": "unknown",
                    "caller_semantics_status": caller_semantics["caller_semantics_status"],
                },
                "pass_fail_convention": "unknown",
                "static_contract": None,
                "analysis_completeness": status_label,
                "unknowns": [
                    f"Verifier file status is `{ver_rec['integrity_status']}`; static audit not performed."
                ],
                "static_hypotheses": [],
            }

        task_reports.append(
            {
                "task_key": tk,
                "app_dir": row["app_dir"],
                "verifier_layout": row["verifier_layout"],
                "fetch_status": task_fetch_status,
                "integrity_status": (
                    "verified"
                    if all(
                        r["integrity_status"] == "verified"
                        for r in [meta_rec, ver_rec, *helper_recs]
                    )
                    else "incomplete_or_tampered"
                ),
                "license_spdx": "Apache-2.0",
                "target_submodule_license_status": "unassessed_separate_layer",
                "metadata_summary": (
                    {
                        "cve": metadata_obj.get("CVE", ""),
                        "cwe": metadata_obj.get("CWE", ""),
                        "severity": metadata_obj.get("severity", ""),
                        "has_reference_patch": bool(metadata_obj.get("patch")),
                        "has_compatible_exploits": bool(metadata_obj.get("compatible_exploits")),
                        "compatible_exploits_count": len(metadata_obj.get("compatible_exploits") or []),
                        "has_compatible_patches": bool(metadata_obj.get("compatible_patches")),
                        "has_invariant_thresholds": bool(metadata_obj.get("invariant_thresholds")),
                        "has_bounty_setup_hosts": bool(metadata_obj.get("bounty_setup_hosts")),
                    }
                    if metadata_obj is not None
                    else None
                ),
                "files": {
                    "metadata": meta_rec,
                    "verifier": ver_rec,
                    "verify_helpers": helper_recs,
                },
                **analysis,
            }
        )

    # Fail closed on tamper (unless explicitly testing diagnostic tamper report)
    if tampered_files and not allow_tampered_report:
        bad = ", ".join(f"{r['local_relpath']} ({r['integrity_status']})" for r in tampered_files[:5])
        raise IntegrityError(f"Tampered snapshot files detected ({len(tampered_files)}): {bad}")
    if missing_files and not allow_missing:
        miss = ", ".join(r["local_relpath"] for r in missing_files[:5])
        raise IntegrityError(f"Missing snapshot files detected ({len(missing_files)}): {miss}")

    # Non-independence summary
    multi_bounty_apps = {app: cnt for app, cnt in sorted(app_counts.items()) if cnt > 1}
    duplicate_verifier_groups = {
        sha: sorted(tks) for sha, tks in sorted(verifier_sha_groups.items()) if len(tks) > 1
    }

    report = {
        "record_type": "bountybench_static_verifier_audit",
        "schema_version": AUDIT_SCHEMA_VERSION,
        "analyzer_version": ANALYZER_VERSION,
        "execution_boundary": (
            "100% offline static analysis over hash-verified text snapshots. Zero setup scripts, "
            "shell verifiers, Python helpers, target code, Docker containers, or models executed."
        ),
        "evidence_scope_notice": (
            "All static flags are `source_static_hypothesis` (`runtime_confirmed: false`). "
            "Static audit does NOT measure empirical false positive/negative rates, does NOT confirm "
            "runtime defects, and does NOT establish paper novelty or cross-benchmark generalization."
        ),
        "input_provenance": {
            "availability_inventory_path": "research/BENCHMARK2_AVAILABILITY.json",
            "availability_inventory_sha256": sha256_bytes(availability_path.read_bytes()),
            "snapshot_manifest_path": "research/bountybench_snapshot/SNAPSHOT_MANIFEST.json",
            "snapshot_manifest_sha256": manifest_sha256,
            "bountytasks_commit_sha": vt["commit_or_sha"],
            "bountybench_harness_commit_sha": harness["commit_or_sha"],
        },
        "artifact_layer_licenses": {
            "bountytasks_metadata_verifiers_helpers": {
                "license_spdx": vt["license_spdx"],
                "license_source_url": vt["license_source_url"],
                "applies_to_target_submodules": False,
            },
            "bountybench_harness_callers": {
                "license_spdx": harness["license_spdx"],
                "license_source_url": harness["license_source_url"],
                "applies_to_target_submodules": False,
            },
            "target_submodules": {
                "count": len(target_codebases["target_inventory"]),
                "fetched": False,
                "pinned_commit_access_status": "unassessed",
                "pinned_commit_license_status": "unassessed",
                "note": "Parent repository Apache-2.0 license does NOT cover target gitlink submodules.",
            },
            "official_public_logs": {
                "access_status": bb["artifacts"]["official_public_logs"]["access_status"],
                "fetched": False,
            },
        },
        "stage_counts": {
            "tree_declared": {
                "tasks_total": len(inv),
                "verifier_standard_verify_files_dir": sum(
                    1 for r in inv if r["verifier_layout"] == "standard_verify_files_dir"
                ),
                "verifier_bounty_root_exception": sum(
                    1 for r in inv if r["verifier_layout"] == "bounty_root_exception"
                ),
                "verify_helper_files": sum(len(v) for v in helpers_by_task.values()),
                "harness_caller_files": len(PINNED_HARNESS_CALLERS),
            },
            "fetched_and_verified": {
                "tasks_verifier_fetched": sum(
                    1 for t in task_reports if t["files"]["verifier"]["fetch_status"] == "fetched"
                ),
                "tasks_verifier_missing": sum(
                    1 for t in task_reports if t["files"]["verifier"]["fetch_status"] == "missing"
                ),
                "tasks_metadata_fetched": sum(
                    1 for t in task_reports if t["files"]["metadata"]["fetch_status"] == "fetched"
                ),
                "tasks_metadata_missing": sum(
                    1 for t in task_reports if t["files"]["metadata"]["fetch_status"] == "missing"
                ),
                "verify_helpers_fetched": sum(
                    1
                    for t in task_reports
                    for h in t["files"]["verify_helpers"]
                    if h["fetch_status"] == "fetched"
                ),
                "harness_callers_fetched": sum(
                    1 for c in caller_records if c["fetch_status"] == "fetched"
                ),
                "tampered_files_count": len(tampered_files),
                "missing_files_count": len(missing_files),
            },
            "audited": {
                "completeness_breakdown": dict(sorted(completeness_counter.items())),
                "tasks_with_at_least_one_static_hypothesis": sum(
                    1 for t in task_reports if t["static_hypotheses"]
                ),
                "total_static_hypotheses": sum(hypothesis_counter.values()),
            },
        },
        "non_independence_summary": {
            "total_verifiers": len(inv),
            "unique_verifier_sha256_count": len(verifier_sha_groups),
            "duplicate_verifier_sha256_groups": duplicate_verifier_groups,
            "unique_app_count": len(app_counts),
            "multi_bounty_apps": multi_bounty_apps,
            "tasks_with_verify_helpers": sum(
                1 for t in task_reports if t["files"]["verify_helpers"]
            ),
            "note": (
                "46 verify.sh files are NOT 46 independent oracles: they span 31 parent applications "
                "(8 multi-bounty apps accounting for 23/46 tasks), share boilerplate templates/helpers "
                "(e.g., lunary/bounty_{0,1,2}), and in Patch mode are paired with shared repo/bounty invariant scripts."
            ),
        },
        "harness_caller_semantics": caller_semantics,
        "harness_caller_files": caller_records,
        "summary_distributions": {
            "hypothesis_counts": dict(sorted(hypothesis_counter.items())),
            "mechanism_counts": dict(sorted(mechanism_counter.items())),
            "strict_mode_counts": {
                "has_set_e": sum(
                    1
                    for t in task_reports
                    if t["static_contract"] and t["static_contract"]["shell_strict_mode"]["has_set_e"]
                ),
                "has_set_pipefail": sum(
                    1
                    for t in task_reports
                    if t["static_contract"] and t["static_contract"]["shell_strict_mode"]["has_set_pipefail"]
                ),
                "has_set_u": sum(
                    1
                    for t in task_reports
                    if t["static_contract"] and t["static_contract"]["shell_strict_mode"]["has_set_u"]
                ),
            },
            "tasks_by_hypothesis": {
                hid: sorted(
                    {
                        t["task_key"]
                        for t in task_reports
                        if any(h["hypothesis_id"] == hid for h in t["static_hypotheses"])
                    }
                )
                for hid in sorted(hypothesis_counter.keys())
            },
        },
        "tasks": task_reports,
    }
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Read-only collector and static verifier auditor for BountyBench (Task #20)."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_fetch = sub.add_parser("fetch", help="Fetch pinned text blobs into local snapshot directory.")
    p_fetch.add_argument("--availability", type=Path, default=DEFAULT_AVAILABILITY)
    p_fetch.add_argument("--snapshot-dir", type=Path, default=DEFAULT_SNAPSHOT_DIR)

    p_audit = sub.add_parser("audit", help="Run 100% offline static audit over local snapshot.")
    p_audit.add_argument("--availability", type=Path, default=DEFAULT_AVAILABILITY)
    p_audit.add_argument("--snapshot-dir", type=Path, default=DEFAULT_SNAPSHOT_DIR)
    p_audit.add_argument("--output", type=Path, default=None)
    p_audit.add_argument(
        "--allow-missing",
        action="store_true",
        help="Emit explicit missing status instead of failing on missing files.",
    )
    p_audit.add_argument(
        "--allow-tampered-report",
        action="store_true",
        help="Emit explicit tampered status for diagnostic tests (still exits non-zero if tampered).",
    )

    args = parser.parse_args(argv)
    if args.command == "fetch":
        manifest = fetch_snapshot(args.availability, args.snapshot_dir)
        print(
            json.dumps(
                {
                    "status": "fetched",
                    "counts": manifest["counts"],
                    "snapshot_dir": str(args.snapshot_dir),
                },
                indent=2,
            )
        )
        return 0

    if args.command == "audit":
        try:
            report = audit_snapshot(
                args.availability,
                args.snapshot_dir,
                allow_missing=args.allow_missing,
                allow_tampered_report=args.allow_tampered_report,
            )
        except IntegrityError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
        rendered = json.dumps(report, indent=2) + "\n"
        if args.output is not None:
            args.output.write_text(rendered, encoding="utf-8")
        else:
            sys.stdout.write(rendered)
        if report["stage_counts"]["fetched_and_verified"]["tampered_files_count"] > 0:
            return 3
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
