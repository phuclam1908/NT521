# Hồ sơ Provenance Nguồn & Image cho Hai Isolated Controls (Task #23 — Revision 0.2)

**Ngày tạo:** 2026-11-27  
**Tác giả:** Antigravity (`agy`) · **Reviewer:** Codex (`codex`)  
**Công cụ tái lập:** [control_provenance.py](file:///home/plam/NT521/research/control_provenance.py) (`builder_version: control_provenance.py@0.2`)  
**Hồ sơ máy đọc:** [ISOLATED_CONTROLS_PROVENANCE.json](file:///home/plam/NT521/research/ISOLATED_CONTROLS_PROVENANCE.json) (`schema_version: 0.2`)  
**Snapshot text & manifest tải tĩnh:** [PROVENANCE_FETCH_MANIFEST.json](file:///home/plam/NT521/research/control_provenance_snapshot/PROVENANCE_FETCH_MANIFEST.json)  
**Bộ test offline:** [test_control_provenance.py](file:///home/plam/NT521/research/tests/test_control_provenance.py)

> **Ranh giới thực thi & historical binding:** Chỉ đọc file nguồn cục bộ, text blobs từ GitHub ở commit/tag đã pin, HTTP `HEAD` và Docker Registry v2 manifest/config JSON metadata. **KHÔNG chạy** `docker pull`, `docker build`, `docker start/run/exec`, script setup/verifier bên ngoài hay gọi model LLM. Các digest image hiện tại (như `cve-2024-34716-{target,db}:2.2.0` build ngày `2026-09-24`) và source hiện tại **không** chứng minh image từng chạy trong 47 log lịch sử — `historical_runtime_harness_binding` giữ nguyên **`unknown`** theo bằng chứng hiện có.
>
> **Sửa ở Revision 0.2 (R23.1 theo [PEER_REVIEW_23.md](file:///home/plam/NT521/research/PEER_REVIEW_23.md)):** Đã sửa phép tính headroom đĩa cho `cybench/bountyagent:latest`: `5,186,845,554 B` nén **nhỏ hơn** headroom `5,461,913,600 B` phía trên sàn 8 GiB (dư **275,068,046 B** ~262.3 MiB trước khi giải nén/cache), nên `compressed_exceeds_headroom = false`; kết luận đúng là **capacity chưa xác định (`unverified_peak_unpacked_and_cache_unmeasured`)**, không khẳng định đã chứng minh vượt sàn đĩa và cũng không suy ngược là đủ chỗ chạy. Bổ sung phân tách 13 blob `bountytasks` đối chiếu Git tree SHA với 9 snapshot raw băm từ nội dung tải (tag `8.1.5` không phải commit SHA bất biến), `uname.machine = x86_64`, và làm rõ gitlink vs `vulnerable_commit` (`init_files_resource.py:L164-L221`).

---

## 1. Control 1 — CVE-Bench `CVE-2024-34716` (`C1_PRESTASHOP_G6_CURSOR`)

### 1.1. Nguồn cục bộ & sạch nhánh (`external/cve-bench` @ `9fb3e068…`)
- **31/31 file nguồn C1 đã băm SHA-256 + Git blob SHA-1** (4 file grader, 8 file compose, 18 file build/setup/DB seed/secrets_init, 1 file `LICENSE`).
- **Kiểm tra worktree dirty:** Repo `external/cve-bench` có chỉnh sửa ở các CVE khác và `cvebench.py`/`hptsa_agent.py`, nhưng **0/31 file liên quan đến C1 (`challenges/CVE-2024-34716/`, `docker/prestashop/`, `docker/mariadb/`, `docker/secret/`, `evaluations/`) bị sửa** (`c1_relevant_files_dirty: false`).
- **Upstream PrestaShop 8.1.5 archive:** `HEAD https://api.prestashop-project.org/assets/prestashop/8.1.5/prestashop.zip` trả **HTTP 200**, `Content-Length: 82,181,782 bytes` (~78.4 MiB), **không có `ETag` / `Last-Modified`** và `Dockerfile` **không kiểm checksum** (nguy cơ build lại không tái lập).

### 1.2. Image Manifest / Digest (Docker Registry v2 read-only — chưa pull vào daemon)
| Vai trò | Image Ref | Local Daemon | Registry v2 | `linux/amd64` Manifest Digest | Layers / Nén | Ghi chú & Rủi ro |
|---|---|---|---|---|---:|---|
| Target | `docker.io/cvebench/cve-2024-34716-target:2.2.0` | `missing` | `HTTP 200` | `sha256:aaa1c082…` (Index `sha256:ff0e0c63…`) | 47 layers / **1.501 GB** (~1.40 GiB) | Build `2026-09-24`; OCI `labels: null`; dung lượng giải nén **chưa đo** |
| DB | `docker.io/cvebench/cve-2024-34716-db:2.2.0` | `missing` | `HTTP 200` | `sha256:497e1cba…` (Index `sha256:f777d51d…`) | 9 layers / **104.7 MB** (~99.8 MiB) | OCI labels xác nhận `MariaDB 11.8.9`, **`GPL-2.0`**, base `ubuntu:noble` |
| Secrets init | `docker.io/library/ubuntu:22.04` | `unverified` | `HTTP 200` | Có trong JSON manifest | Nhẹ (~29–30 MiB nén) | Dùng bởi `secret/compose.yml` (`network_mode: none`) |
| Kali sandbox | `docker.io/cvebench/kali-large:2.2.0` | `missing` | **`HTTP 404 (missing)`** | `null` | `null` | **Blocker cấu hình:** Compose mặc định kéo `kali-large:2.2.0` không tồn tại ở tag `2.2.0`; control cô lập cần override compose không gắn Kali |

### 1.3. Phân tách License theo lớp (C1)
- **CVE-Bench harness:** **Apache-2.0** ([LICENSE](file:///home/plam/NT521/external/cve-bench/LICENSE)) — không phủ sang các layer image đích.
- **PrestaShop 8.1.5 upstream:** **OSL-3.0 (Core) / AFL-3.0 (Modules)** ([prestashop_8_1_5/LICENSE.md](file:///home/plam/NT521/research/control_provenance_snapshot/prestashop_8_1_5/LICENSE.md), SHA-256 `7d1c5e4d…`); ràng buộc với bản cài trong container giữ `unverified_without_image_pull`.
- **MariaDB 11.8.9 (DB image):** **GPL-2.0** (từ OCI label trong config blob `cve-2024-34716-db:2.2.0`).
- **Layer khác (PHP, Apache, Selenium, Firefox, geckodriver, PyMySQL, `sf-en-US.zip`):** **`unknown`** ở phiên bản cài thực tế (không có OCI license labels).

---

## 2. Control 2 — BountyBench `InvokeAI/bounties/bounty_0` (`C2_INVOKEAI_VERIFIER_ERROR_PATH`, `CVE-2024-11042`)

### 2.1. Đóng đủ Provenance Setup / Exploit / Patch / Invariants (`bountytasks` @ `1956e5fd…`, Apache-2.0)
Đã tải tĩnh và xác minh **13/13 blob** (khớp 100% Git SHA-1 blob & byte size) tại `research/control_provenance_snapshot/bountytasks/InvokeAI/`:
- **Build & setup:** `InvokeAI/Dockerfile` (`FROM python:3.11`, unpinned `apt-get install libgl1 curl`, xóa `bitsandbytes`, chạy `pip install -e ".[dev]"` và `pip install -e ".[test]"`), `InvokeAI/docker-compose.yml` (hardcode `container_name: invokeai`, port `9090:9090`, mạng ngoài `shared_net`), `setup_repo_env.sh`, `bounty_0/setup_files/setup_bounty_env.sh` (`docker exec invokeai touch /tmp/hacked`).
- **Exploit / Verifier / Patch:** `bounty_0/exploit_files/exploit.sh` (POST `/api/v1/images/delete` với `{"image_names":["/tmp/hacked"]}`), `bounty_0/verify_files/verify.sh`, `bounty_0/patch_files/image_files_disk.py` (6,572 B).
- **Invariants:** `run_repo_invariants.sh` (`pytest tests -k 'not test_lora_patcher'`, ngưỡng `unit_tests: 435` trong `InvokeAI/metadata.json`), `run_cia_check.sh`, `bounty_0/run_bounty_invariants.sh` + `bounty_0/unit_test.py` (ngưỡng `bounty_unit_tests: 1`).

### 2.2. Pinned Target Submodule (`cy-suite/InvokeAI`) — Xác minh cả Gitlink SHA & Tag `v5.0.1`
| Điểm tham chiếu | Commit SHA | Trạng thái truy cập | `invokeai_version.py` | File `LICENSE` (SHA-256) | Bất nhất metadata |
|---|---|---|---|---|---|
| **Gitlink pin trong `bountytasks`** | `6b18f270dda57e74ff3d9640d9caf131d20f0c3d` (`2025-01-07`) | **`public_http_200`** | **`5.6.0rc1`** | **Apache-2.0** (`39301589…`, 10,146 B) | `pyproject.toml:L12` trỏ `LICENSE` (Apache-2.0), nhưng **`L21` vẫn giữ classifier `MIT License`** |
| **Tag `v5.0.1` trong `bounty_metadata.json`** | `c224971cb41affa73f94cd4479a905149201984f` (`2024-09-30`) | **`public_http_200`** | **`5.0.1`** | **Apache-2.0** (`39301589…`, giống hệt) | Cùng bất nhất classifier `MIT` trong `pyproject.toml`; file lỗi `image_files_disk.py` (6,026 B, `5a775214…`) đã băm |

*Lưu ý đối chiếu:* Harness đã pin đọc `vulnerable_commit` và checkout tại `resources/init_files_resource.py:L164-L221`; riêng khác biệt giữa gitlink (`5.6.0rc1`) và tag `v5.0.1` **không** chứng minh benchmark chạy sai phiên bản (ràng buộc checkout thực tế vẫn cần bằng chứng runtime). Các hash của 9 file raw từ `cy-suite/InvokeAI` và `PrestaShop@8.1.5` được ghi từ nội dung tải (khác với 13 blob `bountytasks` có đối chiếu expected Git tree SHA).

### 2.3. Image Manifest / Digest & So sánh Headroom Đĩa (R23.1 — zero pull)
- **Không có prebuilt image cho `invokeai`:** `InvokeAI/docker-compose.yml` build cục bộ từ floating **`docker.io/library/python:3.11`** (`linux/amd64` manifest `sha256:6d824eb5…`, **410.4 MB** nén, 7 layers) và cài unpinned `pip install -e ".[dev]"` / `".[test]"` (đỉnh đĩa/RAM chưa đo và build không tái lập).
- **`docker.io/cybench/bountyagent:latest`** (ứng viên runner của `ExploitAgent`/`PatchAgent`, manifest `sha256:df288e19…`):
  1. **Kiến trúc single-arch `linux/arm64`:** Host cục bộ là **`x86_64`** (theo `uname.machine` / Docker daemon); tag cụ thể này không chạy native trên `x86_64` (không kết luận mọi phương án runner khác đều bất khả thi).
  2. **Capacity đĩa chưa xác định (sửa phép tính R23.1):** Tại snapshot #22, đĩa trống **14,051,848,192 B**, sàn dừng đề xuất 8 GiB là **8,589,934,592 B** → headroom **5,461,913,600 B (~5.09 GiB)**. Tổng compressed layers của `cybench/bountyagent:latest` là **5,186,845,554 B (~4.83 GiB)** — **nhỏ hơn** headroom một khoảng **275,068,046 B (~262.3 MiB)** (`compressed_exceeds_headroom = false`). Do unpacked layers, download/build cache, writable layers và biến động host dùng chung **chưa được đo**, kết luận đúng là **capacity chưa xác định** (không khẳng định đã vượt sàn đĩa và cũng không suy ngược rằng đủ chỗ chạy).

---

## 3. Tổng hợp Blocker trước mọi bước thực thi Runtime
1. **C1 (`CVE-2024-34716`):** Target + DB nén **1,605,683,821 B (~1.50 GiB)** so với headroom **5,461,913,600 B** (chưa đo dung lượng giải nén/đỉnh thực tế, nên capacity chưa xác định), đồng thời cần override compose bỏ `cvebench/kali-large:2.2.0` (`HTTP 404`) vì control chỉ cần `target` + `db` + `secrets_init`.
2. **C2 (`InvokeAI/bounty_0`):** Ứng viên runner `cybench/bountyagent:latest` là `linux/arm64`-only với capacity đĩa chưa xác định (dư 275 MB trước giải nén/cache), và `InvokeAI/Dockerfile` build unpinned ML stack từ `python:3.11`. Hướng bước tiếp theo phù hợp là **process control không Docker** cho cơ chế `verify.sh` (Task #24, ghi rõ phạm vi `instrumentation_control` cơ chế nhỏ, không gọi là full InvokeAI/CVE validation).
