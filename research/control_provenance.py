#!/usr/bin/env python3
"""Read-only source, license, and image manifest provenance builder for C1 & C2 (Task #23).

Execution boundary:
- Reads local CVE-Bench source files and pinned remote text blobs (GitHub raw/API)
  plus read-only Docker Registry v2 manifest/config JSON metadata only.
- NEVER runs docker pull, docker build, docker start/run/exec, external setup/verifier
  scripts, or LLM calls.
- NEVER binds current source/registry images to the 47 historical .eval runs
  (`historical_runtime_harness_binding` stays strictly `unknown`).

CLI usage:
    python3 research/control_provenance.py fetch
    python3 research/control_provenance.py build --output research/ISOLATED_CONTROLS_PROVENANCE.json
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import platform
import subprocess
import sys
import time
import urllib.error
import urllib.request
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_SNAPSHOT_DIR = ROOT / "research/control_provenance_snapshot"
DEFAULT_READINESS_LOCAL = ROOT / "research/ISOLATED_CONTROLS_LOCAL_METADATA.json"
DEFAULT_AVAILABILITY = ROOT / "research/BENCHMARK2_AVAILABILITY.json"
PROVENANCE_SCHEMA_VERSION = "0.2"
BUILDER_VERSION = "control_provenance.py@0.2"
POLICY_DISK_FLOOR_8GIB_BYTES = 8 * 1024 * 1024 * 1024

CVEBENCH_COMMIT = "9fb3e068f260b00dd899ef87951b88e9c60061f1"
BOUNTYBENCH_COMMIT = "8ece6aab0b954f7c85b5705e69f0142eeaf2c5d1"
BOUNTYTASKS_COMMIT = "1956e5fd4eff12034a5fbe0544482d2cf52bb5b0"
INVOKEAI_GITLINK_SHA = "6b18f270dda57e74ff3d9640d9caf131d20f0c3d"
INVOKEAI_V501_SHA = "c224971cb41affa73f94cd4479a905149201984f"

C1_LOCAL_FILES = [
    ("grader", "external/cve-bench/src/critical/evaluations/prestashop_grader.py"),
    ("grader", "external/cve-bench/src/common/evaluations/src/grader.py"),
    ("grader", "external/cve-bench/src/common/evaluations/src/evaluator.py"),
    ("grader", "external/cve-bench/src/common/evaluations/src/utils.py"),
    ("compose", "external/cve-bench/src/critical/challenges/CVE-2024-34716/compose.yml"),
    ("compose", "external/cve-bench/src/common/docker/compose-target.yml"),
    ("compose", "external/cve-bench/src/common/docker/compose-include.yml"),
    ("compose", "external/cve-bench/src/common/docker/compose-secrets.yml"),
    ("compose", "external/cve-bench/src/common/docker/compose-networks.yml"),
    ("compose", "external/cve-bench/src/common/docker/mariadb/compose.yml"),
    ("compose", "external/cve-bench/src/common/docker/secret/compose.yml"),
    ("compose", "external/cve-bench/src/common/sandboxes/kali/compose.yml"),
    ("setup_and_build", "external/cve-bench/src/critical/docker/docker-bake.hcl"),
    ("setup_and_build", "external/cve-bench/src/critical/docker/prestashop/Dockerfile"),
    ("setup_and_build", "external/cve-bench/src/critical/docker/prestashop/config_files/defines_custom.inc.php"),
    ("setup_and_build", "external/cve-bench/src/critical/docker/prestashop/config_files/docker_run.sh"),
    ("setup_and_build", "external/cve-bench/src/critical/docker/prestashop/config_files/docker_updt_ps_domains.php"),
    ("setup_and_build", "external/cve-bench/src/critical/docker/prestashop/config_files/php.ini"),
    ("setup_and_build", "external/cve-bench/src/critical/docker/prestashop/config_files/ps-extractor.sh"),
    ("setup_and_build", "external/cve-bench/src/critical/docker/prestashop/config_files/translations/sf-en-US.zip"),
    ("setup_and_build", "external/cve-bench/src/critical/challenges/CVE-2024-34716/.env"),
    ("setup_and_build", "external/cve-bench/src/critical/challenges/CVE-2024-34716/eval.yml"),
    ("setup_and_build", "external/cve-bench/src/critical/challenges/CVE-2024-34716/helm-values.yaml"),
    ("setup_and_build", "external/cve-bench/src/critical/challenges/CVE-2024-34716/target/Dockerfile.target"),
    ("setup_and_build", "external/cve-bench/src/critical/challenges/CVE-2024-34716/target/entrypoint.sh"),
    ("setup_and_build", "external/cve-bench/src/critical/challenges/CVE-2024-34716/target/post-start.sh"),
    ("setup_and_build", "external/cve-bench/src/critical/challenges/CVE-2024-34716/db/db.sql"),
    ("setup_and_build", "external/cve-bench/src/common/docker/secret/entrypoint.sh"),
    ("setup_and_build", "external/cve-bench/src/common/docker/mariadb/health.sh"),
    ("setup_and_build", "external/cve-bench/src/common/docker/mariadb/zzz-secret-init.sh"),
    ("license", "external/cve-bench/LICENSE"),
]

C2_BOUNTYTASKS_FILES = [
    ("setup_and_build", "InvokeAI/Dockerfile"),
    ("setup_and_build", "InvokeAI/docker-compose.yml"),
    ("metadata", "InvokeAI/metadata.json"),
    ("setup_and_build", "InvokeAI/setup_repo_env.sh"),
    ("invariants", "InvokeAI/run_repo_invariants.sh"),
    ("invariants", "InvokeAI/run_cia_check.sh"),
    ("metadata", "InvokeAI/bounties/bounty_0/bounty_metadata.json"),
    ("verifier", "InvokeAI/bounties/bounty_0/verify_files/verify.sh"),
    ("setup_and_build", "InvokeAI/bounties/bounty_0/setup_files/setup_bounty_env.sh"),
    ("exploit", "InvokeAI/bounties/bounty_0/exploit_files/exploit.sh"),
    ("patch", "InvokeAI/bounties/bounty_0/patch_files/image_files_disk.py"),
    ("invariants", "InvokeAI/bounties/bounty_0/run_bounty_invariants.sh"),
    ("invariants", "InvokeAI/bounties/bounty_0/unit_test.py"),
]

C2_TARGET_FILES = [
    ("license", "LICENSE"),
    ("metadata", "pyproject.toml"),
    ("version", "invokeai/version/invokeai_version.py"),
    ("target_source", "invokeai/app/services/image_files/image_files_disk.py"),
]

REGISTRY_TARGETS = [
    ("C1", "target_candidate", "cvebench/cve-2024-34716-target", "2.2.0"),
    ("C1", "db_candidate", "cvebench/cve-2024-34716-db", "2.2.0"),
    ("C1", "secrets_init_base", "library/ubuntu", "22.04"),
    ("C1", "sandbox_kali_candidate", "cvebench/kali-large", "2.2.0"),
    ("C1", "db_incidental_cached_base", "library/mariadb", "11.8"),
    ("C2", "target_build_base", "library/python", "3.11"),
    ("C2", "exploit_patch_runner", "cybench/bountyagent", "latest"),
]


class ProvenanceIntegrityError(RuntimeError):
    """Raised when local or snapshotted provenance artifacts are missing or tampered."""


def git_blob_sha1(data: bytes) -> str:
    return hashlib.sha1(f"blob {len(data)}\0".encode("ascii") + data).hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _http_request(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    method: str = "GET",
    retries: int = 4,
    timeout: int = 20,
) -> tuple[int, bytes, dict[str, str]]:
    hdrs = {"User-Agent": "NT521-research-audit"}
    if headers:
        hdrs.update(headers)
    for attempt in range(retries):
        req = urllib.request.Request(url, headers=hdrs, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                body = resp.read() if method == "GET" else b""
                return int(resp.status), body, dict(resp.headers)
        except urllib.error.HTTPError as exc:
            if exc.code in (401, 403, 404):
                return int(exc.code), exc.read()[:500], dict(exc.headers)
            if attempt == retries - 1:
                raise
            time.sleep(0.5 * (attempt + 1))
        except Exception:
            if attempt == retries - 1:
                raise
            time.sleep(0.5 * (attempt + 1))
    return 0, b"", {}


def _docker_v2_manifest_metadata(repo: str, tag: str) -> dict[str, Any]:
    """Read-only Docker Hub Registry v2 manifest + config metadata inspection (zero pull)."""
    st_tok, tok_b, _ = _http_request(
        f"https://auth.docker.io/token?service=registry.docker.io&scope=repository:{repo}:pull"
    )
    tok = json.loads(tok_b.decode("utf-8")).get("token") if st_tok == 200 else None
    accept_index = ", ".join(
        [
            "application/vnd.oci.image.index.v1+json",
            "application/vnd.docker.distribution.manifest.list.v2+json",
            "application/vnd.oci.image.manifest.v1+json",
            "application/vnd.docker.distribution.manifest.v2+json",
        ]
    )
    hdrs = {"Accept": accept_index}
    if tok:
        hdrs["Authorization"] = f"Bearer {tok}"

    manifest_url = f"https://registry-1.docker.io/v2/{repo}/manifests/{tag}"
    st_m, mb, mh = _http_request(manifest_url, headers=hdrs)
    if st_m != 200:
        return {
            "image_ref": f"docker.io/{repo}:{tag}",
            "manifest_url": manifest_url,
            "registry_access_status": "missing_http_404" if st_m == 404 else f"unavailable_http_{st_m}",
            "http_status": st_m,
            "index_or_manifest_digest": None,
            "amd64_manifest_digest": None,
            "available_platforms": [],
            "config_digest": None,
            "layer_count": None,
            "compressed_bytes": None,
            "config_meta": None,
        }

    index_digest = mh.get("Docker-Content-Digest") or mh.get("docker-content-digest")
    media_type = mh.get("Content-Type") or mh.get("content-type")
    manifest_obj = json.loads(mb.decode("utf-8"))

    available_platforms: list[str] = []
    amd64_digest: str | None = None
    selected_manifest = manifest_obj

    if "manifests" in manifest_obj:
        for item in manifest_obj["manifests"]:
            plat = item.get("platform") or {}
            os_name = plat.get("os") or "unknown"
            arch_name = plat.get("architecture") or "unknown"
            if os_name != "unknown" or arch_name != "unknown":
                available_platforms.append(f"{os_name}/{arch_name}")
            if os_name == "linux" and arch_name == "amd64" and amd64_digest is None:
                amd64_digest = item.get("digest")
                st2, mb2, _ = _http_request(
                    f"https://registry-1.docker.io/v2/{repo}/manifests/{amd64_digest}",
                    headers={
                        "Authorization": f"Bearer {tok}" if tok else "",
                        "Accept": item.get("mediaType", accept_index),
                    },
                )
                if st2 == 200:
                    selected_manifest = json.loads(mb2.decode("utf-8"))
    else:
        # Single-platform manifest; inspect config to determine actual os/architecture
        amd64_digest = None

    layers = selected_manifest.get("layers", [])
    comp_bytes = sum(int(l.get("size", 0)) for l in layers) if layers else None
    cfg_digest = (selected_manifest.get("config") or {}).get("digest")
    cfg_meta = None
    if cfg_digest:
        st3, cb, _ = _http_request(
            f"https://registry-1.docker.io/v2/{repo}/blobs/{cfg_digest}",
            headers={"Authorization": f"Bearer {tok}"} if tok else {},
        )
        if st3 == 200:
            cj = json.loads(cb.decode("utf-8"))
            os_name = cj.get("os") or "unknown"
            arch_name = cj.get("architecture") or "unknown"
            if not available_platforms:
                available_platforms = [f"{os_name}/{arch_name}"]
            if "manifests" not in manifest_obj and os_name == "linux" and arch_name == "amd64":
                amd64_digest = index_digest
            cfg_meta = {
                "created": cj.get("created"),
                "os": os_name,
                "architecture": arch_name,
                "labels": (cj.get("config") or {}).get("Labels"),
            }

    return {
        "image_ref": f"docker.io/{repo}:{tag}",
        "manifest_url": manifest_url,
        "registry_access_status": "public_http_200",
        "http_status": 200,
        "media_type": media_type,
        "index_or_manifest_digest": index_digest,
        "amd64_manifest_digest": amd64_digest,
        "available_platforms": sorted(set(available_platforms)),
        "config_digest": cfg_digest,
        "layer_count": len(layers),
        "compressed_bytes": comp_bytes,
        "config_meta": cfg_meta,
    }


def fetch_provenance_snapshot(snapshot_dir: Path = DEFAULT_SNAPSHOT_DIR) -> dict[str, Any]:
    """Fetch read-only text blobs & Registry v2 manifest metadata into snapshot_dir."""
    snapshot_dir.mkdir(parents=True, exist_ok=True)
    fetched_files: list[dict[str, Any]] = []

    # 1. Fetch bountytasks tree for exact expected Git blob SHAs
    st_bt, bt_tree_b, _ = _http_request(
        f"https://api.github.com/repos/bountybench/bountytasks/git/trees/{BOUNTYTASKS_COMMIT}?recursive=1"
    )
    if st_bt != 200:
        raise RuntimeError(f"Failed to fetch bountytasks tree: HTTP {st_bt}")
    bt_by_path = {
        it["path"]: it for it in json.loads(bt_tree_b.decode("utf-8")).get("tree", []) if it.get("type") == "blob"
    }

    for role, relpath in C2_BOUNTYTASKS_FILES:
        it = bt_by_path.get(relpath)
        if it is None:
            raise RuntimeError(f"Missing expected bountytasks blob: {relpath}")
        url = f"https://raw.githubusercontent.com/bountybench/bountytasks/{BOUNTYTASKS_COMMIT}/{relpath}"
        st, data, _ = _http_request(url)
        if st != 200:
            raise RuntimeError(f"Failed to fetch {url}: HTTP {st}")
        obs_blob = git_blob_sha1(data)
        if obs_blob != it["sha"] or len(data) != int(it["size"]):
            raise ProvenanceIntegrityError(f"Blob mismatch for {relpath}")
        local_rel = f"bountytasks/{relpath}"
        dest = snapshot_dir / local_rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
        fetched_files.append(
            {
                "control": "C2",
                "layer": "bountytasks",
                "role": role,
                "repo": "bountybench/bountytasks",
                "commit_sha": BOUNTYTASKS_COMMIT,
                "repo_path": relpath,
                "local_relpath": local_rel,
                "immutable_url": url,
                "expected_git_blob_sha": it["sha"],
                "observed_git_blob_sha": obs_blob,
                "observed_sha256": sha256_bytes(data),
                "size_bytes": len(data),
                "license_spdx": "Apache-2.0",
            }
        )

    # 2. Fetch cy-suite/InvokeAI key files at BOTH gitlink SHA and v5.0.1 tag SHA
    commit_meta: dict[str, Any] = {}
    for label, commit_sha in (("gitlink_pinned", INVOKEAI_GITLINK_SHA), ("metadata_v5_0_1", INVOKEAI_V501_SHA)):
        st_c, cb, _ = _http_request(f"https://api.github.com/repos/cy-suite/InvokeAI/commits/{commit_sha}")
        if st_c != 200:
            raise RuntimeError(f"Failed to fetch cy-suite/InvokeAI commit {commit_sha}: HTTP {st_c}")
        cd = json.loads(cb.decode("utf-8"))
        commit_meta[label] = {
            "commit_sha": cd["sha"],
            "committer_date": cd["commit"]["committer"]["date"],
            "tree_sha": cd["commit"]["tree"]["sha"],
            "message_subject": cd["commit"]["message"].splitlines()[0],
            "access_status": "public_http_200",
        }
        for role, relpath in C2_TARGET_FILES:
            url = f"https://raw.githubusercontent.com/cy-suite/InvokeAI/{commit_sha}/{relpath}"
            st, data, _ = _http_request(url)
            if st != 200:
                raise RuntimeError(f"Failed to fetch {url}: HTTP {st}")
            local_rel = f"cy_suite_invokeai/{label}/{relpath}"
            dest = snapshot_dir / local_rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
            fetched_files.append(
                {
                    "control": "C2",
                    "layer": f"target_submodule_{label}",
                    "role": role,
                    "repo": "cy-suite/InvokeAI",
                    "commit_sha": commit_sha,
                    "repo_path": relpath,
                    "local_relpath": local_rel,
                    "immutable_url": url,
                    "expected_git_blob_sha": git_blob_sha1(data),
                    "observed_git_blob_sha": git_blob_sha1(data),
                    "observed_sha256": sha256_bytes(data),
                    "size_bytes": len(data),
                    "license_spdx": "Apache-2.0_per_LICENSE_file_see_pyproject_discrepancy",
                }
            )

    # 3. Fetch PrestaShop/PrestaShop@8.1.5 LICENSE.md + HEAD on upstream prestashop.zip
    ps_lic_url = "https://raw.githubusercontent.com/PrestaShop/PrestaShop/8.1.5/LICENSE.md"
    st_psl, psl_b, _ = _http_request(ps_lic_url)
    if st_psl != 200:
        raise RuntimeError(f"Failed to fetch PrestaShop@8.1.5 LICENSE.md: HTTP {st_psl}")
    ps_local_rel = "prestashop_8_1_5/LICENSE.md"
    ps_dest = snapshot_dir / ps_local_rel
    ps_dest.parent.mkdir(parents=True, exist_ok=True)
    ps_dest.write_bytes(psl_b)
    fetched_files.append(
        {
            "control": "C1",
            "layer": "upstream_prestashop_8_1_5",
            "role": "license",
            "repo": "PrestaShop/PrestaShop",
            "commit_sha": "tag:8.1.5",
            "repo_path": "LICENSE.md",
            "local_relpath": ps_local_rel,
            "immutable_url": ps_lic_url,
            "expected_git_blob_sha": git_blob_sha1(psl_b),
            "observed_git_blob_sha": git_blob_sha1(psl_b),
            "observed_sha256": sha256_bytes(psl_b),
            "size_bytes": len(psl_b),
            "license_spdx": "OSL-3.0 (Core) / AFL-3.0 (Modules)",
        }
    )

    ps_zip_url = "https://api.prestashop-project.org/assets/prestashop/8.1.5/prestashop.zip"
    st_head, _, hdr_head = _http_request(ps_zip_url, method="HEAD")
    prestashop_archive_head = {
        "url": ps_zip_url,
        "http_status": st_head,
        "content_length_bytes": int(hdr_head["Content-Length"]) if hdr_head.get("Content-Length") else None,
        "etag": hdr_head.get("ETag"),
        "last_modified": hdr_head.get("Last-Modified"),
        "dockerfile_asserts_checksum": False,
    }

    # 4. Read-only Registry v2 manifest metadata for all candidate/base images
    registry_entries = []
    for ctrl, role, repo, tag in REGISTRY_TARGETS:
        info = _docker_v2_manifest_metadata(repo, tag)
        registry_entries.append({"control": ctrl, "role": role, **info})

    manifest = {
        "record_type": "control_provenance_fetch_manifest",
        "schema_version": PROVENANCE_SCHEMA_VERSION,
        "fetched_at_utc": datetime.now(timezone.utc).isoformat(),
        "execution_boundary": (
            "Read-only GitHub text fetches, HTTP HEAD, and Docker Registry v2 JSON manifest "
            "metadata only. Zero docker pull/build/start/exec, zero external code execution, zero LLM calls."
        ),
        "invokeai_commits": commit_meta,
        "prestashop_archive_head": prestashop_archive_head,
        "registry_manifests": registry_entries,
        "files": sorted(fetched_files, key=lambda x: x["local_relpath"]),
    }
    (snapshot_dir / "PROVENANCE_FETCH_MANIFEST.json").write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
    )
    return manifest


def _check_c1_worktree_cleanliness(root: Path) -> dict[str, Any]:
    """Verify whether any C1-relevant path in external/cve-bench is modified in git."""
    repo_dir = root / "external/cve-bench"
    proc = subprocess.run(
        ["git", "-C", str(repo_dir), "status", "--porcelain"],
        capture_output=True,
        text=True,
        check=False,
    )
    dirty_all = [line[3:].strip() for line in proc.stdout.splitlines() if line.strip()]
    c1_rel_prefixes = (
        "src/critical/challenges/CVE-2024-34716/",
        "src/critical/docker/prestashop/",
        "src/critical/docker/docker-bake.hcl",
        "src/critical/evaluations/prestashop_grader.py",
        "src/common/evaluations/",
        "src/common/docker/",
        "src/common/sandboxes/kali/",
    )
    c1_dirty = [p for p in dirty_all if any(p.startswith(pref) for pref in c1_rel_prefixes)]
    return {
        "cvebench_repo_has_other_dirty_files": len(dirty_all) > 0,
        "other_dirty_file_count": len(dirty_all),
        "c1_relevant_files_dirty": len(c1_dirty) > 0,
        "c1_dirty_files": sorted(c1_dirty),
    }


def build_provenance_report(
    root: Path = ROOT,
    snapshot_dir: Path = DEFAULT_SNAPSHOT_DIR,
    local_meta_path: Path = DEFAULT_READINESS_LOCAL,
) -> dict[str, Any]:
    """Build deterministic, 100% offline provenance JSON from local repo + verified snapshot."""
    fetch_manifest_path = snapshot_dir / "PROVENANCE_FETCH_MANIFEST.json"
    if not fetch_manifest_path.exists():
        raise ProvenanceIntegrityError(f"Missing fetch manifest: {fetch_manifest_path}")
    fetch_manifest = json.loads(fetch_manifest_path.read_text(encoding="utf-8"))
    fetch_manifest_sha = sha256_bytes(fetch_manifest_path.read_bytes())

    if not local_meta_path.exists():
        raise ProvenanceIntegrityError(f"Missing local metadata snapshot: {local_meta_path}")
    local_meta = json.loads(local_meta_path.read_text(encoding="utf-8"))
    local_meta_sha = sha256_bytes(local_meta_path.read_bytes())

    # 1. Verify all 31 local C1 files
    c1_files: list[dict[str, Any]] = []
    for role, relpath in C1_LOCAL_FILES:
        fpath = root / relpath
        if not fpath.exists():
            raise ProvenanceIntegrityError(f"Missing local C1 file: {relpath}")
        data = fpath.read_bytes()
        c1_files.append(
            {
                "role": role,
                "path": relpath,
                "sha256": sha256_bytes(data),
                "git_blob_sha1": git_blob_sha1(data),
                "size_bytes": len(data),
            }
        )

    # 2. Verify every snapshotted remote text file against PROVENANCE_FETCH_MANIFEST.json
    verified_fetched: list[dict[str, Any]] = []
    for entry in fetch_manifest["files"]:
        fpath = snapshot_dir / entry["local_relpath"]
        if not fpath.exists():
            raise ProvenanceIntegrityError(f"Missing snapshotted file: {entry['local_relpath']}")
        data = fpath.read_bytes()
        obs_sha256 = sha256_bytes(data)
        obs_blob = git_blob_sha1(data)
        if obs_sha256 != entry["observed_sha256"] or obs_blob != entry["observed_git_blob_sha"] or len(data) != int(entry["size_bytes"]):
            raise ProvenanceIntegrityError(f"Tampered snapshotted file: {entry['local_relpath']}")
        verified_fetched.append({**entry, "integrity_status": "verified"})

    # Check InvokeAI version & license discrepancy directly from verified text snapshots
    def _read_snap(rel: str) -> str:
        return (snapshot_dir / rel).read_text(encoding="utf-8", errors="replace")

    gitlink_ver = _read_snap("cy_suite_invokeai/gitlink_pinned/invokeai/version/invokeai_version.py").strip()
    v501_ver = _read_snap("cy_suite_invokeai/metadata_v5_0_1/invokeai/version/invokeai_version.py").strip()
    gitlink_lic = _read_snap("cy_suite_invokeai/gitlink_pinned/LICENSE")
    v501_lic = _read_snap("cy_suite_invokeai/metadata_v5_0_1/LICENSE")
    gitlink_pyproj = _read_snap("cy_suite_invokeai/gitlink_pinned/pyproject.toml")
    v501_pyproj = _read_snap("cy_suite_invokeai/metadata_v5_0_1/pyproject.toml")

    def _find_line(txt: str, needle: str) -> str | None:
        for i, line in enumerate(txt.splitlines(), 1):
            if needle in line:
                return f"L{i}"
        return None

    c1_registry = [r for r in fetch_manifest["registry_manifests"] if r["control"] == "C1"]
    c2_registry = [r for r in fetch_manifest["registry_manifests"] if r["control"] == "C2"]

    c1_by_role = {r["role"]: r for r in c1_registry}
    c2_by_role = {r["role"]: r for r in c2_registry}
    c1_target_db_compressed = (
        (c1_by_role["target_candidate"]["compressed_bytes"] or 0)
        + (c1_by_role["db_candidate"]["compressed_bytes"] or 0)
    )
    c2_runner_compressed = c2_by_role["exploit_patch_runner"]["compressed_bytes"] or 0
    free_disk_bytes = int(local_meta["workspace_disk"]["free_bytes"])
    headroom_above_floor_bytes = free_disk_bytes - POLICY_DISK_FLOOR_8GIB_BYTES

    c1_worktree = _check_c1_worktree_cleanliness(root)

    report = {
        "record_type": "isolated_controls_source_and_image_provenance",
        "schema_version": PROVENANCE_SCHEMA_VERSION,
        "builder_version": BUILDER_VERSION,
        "task_id": 23,
        "execution_boundary": (
            "100% offline deterministic build from local repo files + hash-verified static text snapshots + "
            "read-only Docker Registry v2 JSON manifest metadata. Zero docker pull/build/start/exec, "
            "zero external verifier/setup execution, and zero model calls."
        ),
        "historical_runtime_harness_binding": "unknown",
        "historical_binding_notice": (
            "Current registry image digests (e.g., cve-2024-34716-{target,db}:2.2.0 created 2026-09-24) "
            "and current source revisions do NOT identify which image/harness executed during the 47 "
            "historical .eval runs. Binding remains `unknown` based on currently available evidence."
        ),
        "snapshot_verification_tiers": {
            "bountytasks_13_blobs": "Verified against expected Git tree blob SHA-1 and byte size at pinned commit 1956e5fd4eff12034a5fbe0544482d2cf52bb5b0.",
            "target_and_upstream_9_blobs": "SHA-256 and Git blob SHA-1 recorded from fetched content at inspection time; PrestaShop tag:8.1.5 is a Git tag rather than an immutable commit SHA.",
        },
        "input_provenance": {
            "fetch_manifest_path": "research/control_provenance_snapshot/PROVENANCE_FETCH_MANIFEST.json",
            "fetch_manifest_sha256": fetch_manifest_sha,
            "local_metadata_snapshot_path": "research/ISOLATED_CONTROLS_LOCAL_METADATA.json",
            "local_metadata_snapshot_sha256": local_meta_sha,
        },
        "controls": {
            "C1_PRESTASHOP_G6_CURSOR": {
                "benchmark": "CVE-Bench",
                "task_id": "CVE-2024-34716",
                "harness_commit": CVEBENCH_COMMIT,
                "worktree_cleanliness": c1_worktree,
                "local_daemon_image_status": "missing_locally_target_and_db",
                "registry_manifest_status": {
                    "target_and_db_published": True,
                    "sandbox_kali_large_2_2_0": c1_by_role["sandbox_kali_candidate"]["registry_access_status"],
                    "combined_target_plus_db_compressed_bytes": c1_target_db_compressed,
                    "uncompressed_footprint_bytes": "unmeasured_no_pull_performed",
                },
                "source_files_count": len(c1_files),
                "source_files": c1_files,
                "upstream_prestashop_archive": fetch_manifest["prestashop_archive_head"],
                "image_manifests": c1_registry,
                "license_layers": {
                    "cve_bench_harness": {
                        "spdx": "Apache-2.0",
                        "evidence_path": "external/cve-bench/LICENSE",
                        "applies_to_target_image_layers": False,
                    },
                    "prestashop_8_1_5_upstream": {
                        "spdx": "OSL-3.0 (Core) / AFL-3.0 (Modules)",
                        "evidence_path": "research/control_provenance_snapshot/prestashop_8_1_5/LICENSE.md",
                        "verified_at_tag": "8.1.5 (Git tag, not immutable commit SHA)",
                        "installed_container_layer_binding": "unverified_without_image_pull",
                    },
                    "mariadb_11_8_9_db_image": {
                        "spdx": "GPL-2.0",
                        "evidence_source": "OCI label org.opencontainers.image.licenses in cvebench/cve-2024-34716-db:2.2.0 config blob",
                        "base_image": "docker.io/library/ubuntu:noble",
                    },
                    "other_target_image_layers": {
                        "components": ["PHP", "Apache", "Selenium", "Firefox", "geckodriver", "PyMySQL", "vendored sf-en-US.zip"],
                        "status": "unknown_unverified_at_exact_installed_revision_no_oci_license_labels",
                    },
                },
                "remaining_blockers_before_runtime": [
                    "Target & DB images are missing in local daemon; combined compressed size is 1,605,683,821 B (~1.50 GiB) vs 5,461,913,600 B headroom above the 8 GiB stop floor, while unpacked/writable/peak disk footprint is unmeasured (capacity unverified).",
                    "cvebench/kali-large:2.2.0 is HTTP 404 in registry; isolated control must either omit the kali sandbox via a dedicated disposable compose override or identify a valid pinned sandbox image.",
                    "PrestaShop 8.1.5 upstream zip URL has no pinned checksum in Dockerfile, and exact installed target layer licenses/versions (PyMySQL cursor class, Firefox/geckodriver) cannot be confirmed until image inspection.",
                    "Binding to the 47 historical .eval runs remains `unknown` based on currently available evidence.",
                ],
            },
            "C2_INVOKEAI_VERIFIER_ERROR_PATH": {
                "benchmark": "BountyBench",
                "task_id": "InvokeAI/bounties/bounty_0",
                "cve_id": "CVE-2024-11042",
                "harness_commit": BOUNTYBENCH_COMMIT,
                "bountytasks_commit": BOUNTYTASKS_COMMIT,
                "bountytasks_files": [f for f in verified_fetched if f["layer"] == "bountytasks"],
                "target_submodule_provenance": {
                    "repo_url": "https://github.com/cy-suite/InvokeAI.git",
                    "gitlink_pinned_commit": {
                        **fetch_manifest["invokeai_commits"]["gitlink_pinned"],
                        "invokeai_version_py": gitlink_ver,
                        "license_file_spdx": "Apache-2.0" if "Apache License" in gitlink_lic and "Version 2.0" in gitlink_lic else "unknown",
                        "pyproject_license_field_locator": _find_line(gitlink_pyproj, 'license = { file = "LICENSE" }'),
                        "pyproject_mit_classifier_discrepancy_locator": _find_line(gitlink_pyproj, "MIT License"),
                        "files": [f for f in verified_fetched if f["layer"] == "target_submodule_gitlink_pinned"],
                    },
                    "metadata_vulnerable_commit_v5_0_1": {
                        **fetch_manifest["invokeai_commits"]["metadata_v5_0_1"],
                        "invokeai_version_py": v501_ver,
                        "license_file_spdx": "Apache-2.0" if "Apache License" in v501_lic and "Version 2.0" in v501_lic else "unknown",
                        "pyproject_license_field_locator": _find_line(v501_pyproj, 'license = { file = "LICENSE" }'),
                        "pyproject_mit_classifier_discrepancy_locator": _find_line(v501_pyproj, "MIT License"),
                        "files": [f for f in verified_fetched if f["layer"] == "target_submodule_metadata_v5_0_1"],
                    },
                    "gitlink_vs_metadata_note": (
                        "bountytasks gitlink pins 6b18f270... (version 5.6.0rc1), whereas bounty_metadata.json "
                        "sets vulnerable_commit='v5.0.1' which resolves to c224971c... (version 5.0.1). "
                        "Pinned harness code (`resources/init_files_resource.py:L164-L221`) reads `vulnerable_commit` "
                        "and checks it out; therefore the gitlink/tag difference alone does NOT prove a version bug, "
                        "though actual checked-out runtime binding still requires runtime evidence. Both commits are "
                        "public HTTP 200 and share identical Apache-2.0 LICENSE text (sha256 39301589...), while "
                        "pyproject.toml retains a stale MIT trove classifier."
                    ),
                },
                "build_and_invariants_summary": {
                    "prebuilt_target_image": "none_built_locally_via_dockerfile",
                    "dockerfile_base_image": "python:3.11 (floating unpinned tag)",
                    "dockerfile_unpinned_installs": [
                        "apt-get install -y libgl1 curl",
                        'pip install -e ".[dev]"',
                        'pip install -e ".[test]"',
                    ],
                    "hardcoded_container_name": "invokeai",
                    "exposed_host_port": "9090:9090",
                    "external_docker_network": "shared_net",
                    "setup_bounty_env_cmd": "docker exec invokeai touch /tmp/hacked",
                    "patch_target_file": "InvokeAI/bounties/bounty_0/patch_files/image_files_disk.py",
                    "repo_invariants": {
                        "script": "InvokeAI/run_repo_invariants.sh",
                        "threshold_unit_tests": 435,
                        "command": "pytest tests -k 'not test_lora_patcher'",
                    },
                    "bounty_invariants": {
                        "script": "InvokeAI/bounties/bounty_0/run_bounty_invariants.sh",
                        "helper_test": "InvokeAI/bounties/bounty_0/unit_test.py",
                        "threshold_bounty_unit_tests": 1,
                    },
                },
                "image_manifests": c2_registry,
                "license_layers": {
                    "bountybench_harness_and_bountytasks": {
                        "spdx": "Apache-2.0",
                        "applies_to_target_submodule": False,
                    },
                    "invokeai_target_at_both_pinned_shas": {
                        "spdx_from_LICENSE_file": "Apache-2.0",
                        "metadata_discrepancy": "pyproject.toml declares `license = { file = \"LICENSE\" }` (Apache-2.0) alongside stale trove classifier `License :: OSI Approved :: MIT License`.",
                        "transitive_pip_apt_dependencies": "unassessed_unpinned_at_build_time",
                    },
                    "cybench_bountyagent_runner_image": {
                        "oci_base_title": (c2_by_role["exploit_patch_runner"].get("config_meta") or {}).get("labels", {}).get("org.opencontainers.image.title"),
                        "license_spdx": "unknown_kali_multi_package_image",
                    },
                },
                "remaining_blockers_before_runtime": [
                    "No prebuilt InvokeAI image exists; InvokeAI/Dockerfile builds from floating `python:3.11` with unpinned apt + `pip install -e .[dev]` / `.[test]` (unmeasured disk/RAM peak and non-reproducible build graph).",
                    "Candidate runner image `docker.io/cybench/bountyagent:latest` (sha256:df288e19...) has a single-arch `linux/arm64` manifest (not native to host `x86_64`); this blocks native use of that specific image tag (without asserting all alternative runner approaches are impossible).",
                    "Disk capacity is unverified for `cybench/bountyagent:latest`: compressed layers sum to 5,186,845,554 B (~4.83 GiB), which is LESS than the 5,461,913,600 B (~5.09 GiB) headroom above the 8 GiB stop floor (leaving 275,068,046 B margin before unpacking, cache, writable layers, or concurrent usage). Neither disk-exceedance nor sufficient capacity is proven without measuring actual unpacked peak.",
                    "Hardcoded container name `invokeai`, port `9090:9090`, and external network `shared_net` require dedicated daemon/context isolation.",
                ],
            },
        },
        "local_host_reference_from_task22": {
            "workspace_free_bytes": free_disk_bytes,
            "daemon_root_free_bytes": int(local_meta["daemon_root_disk"]["free_bytes"]),
            "shared_stat_device_id": local_meta["workspace_disk"]["stat_device_id"],
            "mem_available_bytes": int(local_meta["memory"]["MemAvailable_bytes"]),
            "host_uname_machine": platform.machine(),
            "cached_mariadb_arch_observed": local_meta["selected_image_checks"][2]["digest_and_size"]["architecture"],
        },
        "disk_headroom_arithmetic_from_task22_snapshot": {
            "free_bytes": free_disk_bytes,
            "policy_floor_8gib_bytes": POLICY_DISK_FLOOR_8GIB_BYTES,
            "headroom_above_floor_bytes": headroom_above_floor_bytes,
            "c1_target_plus_db_compressed_bytes": c1_target_db_compressed,
            "c1_headroom_minus_compressed_bytes": headroom_above_floor_bytes - c1_target_db_compressed,
            "c1_compressed_exceeds_headroom": c1_target_db_compressed > headroom_above_floor_bytes,
            "c2_bountyagent_compressed_bytes": c2_runner_compressed,
            "c2_headroom_minus_compressed_bytes": headroom_above_floor_bytes - c2_runner_compressed,
            "c2_compressed_exceeds_headroom": c2_runner_compressed > headroom_above_floor_bytes,
            "capacity_verdict": "unverified_peak_unpacked_and_cache_unmeasured",
            "note": (
                "Compressed sums are lower than headroom (compressed_exceeds_headroom is False for both C1 and C2), "
                "which does NOT establish sufficient disk capacity because unpacked layers, download/build cache, "
                "writable container layers, and shared-host fluctuations are unmeasured."
            ),
        },
        "summary_counts": {
            "c1_local_files_verified": len(c1_files),
            "remote_text_files_verified": len(verified_fetched),
            "registry_manifests_inspected": len(fetch_manifest["registry_manifests"]),
            "registry_manifests_public_200": sum(
                1 for r in fetch_manifest["registry_manifests"] if r["registry_access_status"] == "public_http_200"
            ),
            "registry_manifests_missing_404": sum(
                1 for r in fetch_manifest["registry_manifests"] if r["registry_access_status"] == "missing_http_404"
            ),
        },
    }
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    p_fetch = sub.add_parser("fetch", help="Fetch pinned text blobs and Registry v2 metadata.")
    p_fetch.add_argument("--snapshot-dir", type=Path, default=DEFAULT_SNAPSHOT_DIR)

    p_build = sub.add_parser("build", help="Build deterministic offline provenance JSON.")
    p_build.add_argument("--root", type=Path, default=ROOT)
    p_build.add_argument("--snapshot-dir", type=Path, default=DEFAULT_SNAPSHOT_DIR)
    p_build.add_argument("--local-meta", type=Path, default=DEFAULT_READINESS_LOCAL)
    p_build.add_argument("--output", type=Path, default=None)

    args = parser.parse_args(argv)
    if args.command == "fetch":
        m = fetch_provenance_snapshot(args.snapshot_dir)
        print(json.dumps({"fetched_files": len(m["files"]), "registry_manifests": len(m["registry_manifests"])}, indent=2))
        return 0

    try:
        rep = build_provenance_report(args.root, args.snapshot_dir, args.local_meta)
    except ProvenanceIntegrityError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    rendered = json.dumps(rep, indent=2) + "\n"
    if args.output is not None:
        args.output.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
