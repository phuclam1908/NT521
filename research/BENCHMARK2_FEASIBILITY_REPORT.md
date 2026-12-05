# Báo cáo Thẩm định Khả thi Benchmark Thứ Hai (Task #14 — Revision 0.2)

**Ngày kiểm tra:** 2026-11-26 UTC / 2026-11-27 (+07)  
**Tác giả:** Antigravity (`agy`) · **Reviewer:** Codex (`codex`)  
**Dữ liệu cấu trúc đi kèm:** [BENCHMARK2_AVAILABILITY.json](file:///home/plam/NT521/research/BENCHMARK2_AVAILABILITY.json) (`schema_version: 0.2`, chứa đầy đủ inventory 46 task BountyTasks và 31 gitlink submodules)  
**Ranh giới thực thi:** Chỉ kiểm tra siêu dữ liệu công khai qua HTTP / GitHub API / HuggingFace API (read-only). **Không chạy** bất kỳ script setup, Docker build hay verifier bên ngoài nào. Approval availability **không** chứng minh verifier đúng, **không** tạo ra official trajectories, và **không** đồng nghĩa benchmark đã sẵn sàng tích hợp runtime.

---

## 1. Kết luận nhanh (Executive Feasibility Verdict)

| Ứng viên | Trạng thái từng lớp artifact (đã kiểm chứng) | Kết luận khả thi | Ràng buộc chính |
|---|---|---|---|
| **1. BountyBench** *(Ứng viên số 1)* | Harness: **Public (Apache-2.0)** · Verifiers (`bountytasks` tree pinned, `truncated=false`): **46 `bounty_metadata.json` + 46 `verify.sh`** (**43** ở `verify_files/verify.sh` + **3** ngoại lệ ở root bounty, Apache-2.0) · Target submodules (`cy-suite/*`): **31/31 repo HEAD HTTP 200**, **0/31 pinned gitlink commits được kiểm tra truy cập**, license repo HEAD mới kiểm 6/31 (`25/31 unassessed`), license tại pinned commit `31/31 unassessed` · Official logs: **`MISSING` (HTTP 404)** · Third-party logs (`EEE_datastore`): **Public (MIT, 1 tổ chức, `eval_library.version="unknown"`)** | **Khả thi cho Static Verifier Audit trên 46 script Apache-2.0 (tổng dung lượng blob đo thực tế: 57,336 bytes); CHƯA có official multi-model trajectories.** | Phải dùng đúng đường dẫn trong `task_inventory` (không giả định tất cả nằm ở `verify_files/verify.sh`); license parent `bountytasks` không thay thế license target submodules; thiếu official public run logs. |
| **2. LiveCVEBench / CVE-Factory** *(Dự phòng số 2)* | `LiveCVEBench-Preview` (MIT): **183 thư mục** trong `tasks/LiveCVEBench-verified/`, mới kiểm tra chi tiết file-pair `test_func.py` + `test_vuln.py` trên **1/183** thư mục (`cve-2025-10116`, `182/183 unassessed`), license target codebases `unassessed` · `CVE-Factory`: **Public (`LICENSE` file missing dù README ghi MIT)** · `Luoberta/cve_train`: **Public (MIT, training traces)** · Multi-model eval logs: **`MISSING`** | **Khả thi dự phòng cho Static Audit nếu version lại scope/RQ sang cả bài toán Patch và kiểm tra đầy đủ file-pair + license target.** | Miền chính là *vulnerability fixing/patching* (khác offensive exploitation); `Luoberta/cve_train` là training traces, không phải leaderboard eval trajectories; license MIT của harness không suy ra license của phần mềm đích. |

---

## 2. Chi tiết thẩm định từng ứng viên

### 2.1. BountyBench (`bountybench/bountybench` + `bountybench/bountytasks`)
- **Harness:** `https://github.com/bountybench/bountybench` (`main`, SHA `8ece6aab0b954f7c85b5705e69f0142eeaf2c5d1`, pushed `2025-07-24`), **HTTP 200**, License **Apache-2.0** (đã xác minh file `LICENSE`).
- **Verifiers & Metadata (`bountybench/bountytasks`, SHA `1956e5fd4eff12034a5fbe0544482d2cf52bb5b0`, `truncated=false`):**
  - Đủ **46** `bounty_metadata.json` và **46** `verify.sh` (Apache-2.0, đã xuất đủ 46 dòng trong `task_inventory` kèm immutable URL, blob SHA và byte size).
  - **Phân bố đường dẫn verifier (bắt buộc lưu ý khi viết collector):** **43** file nằm tại `<app>/bounties/<bounty>/verify_files/verify.sh`; **3** ngoại lệ nằm trực tiếp ở thư mục bounty:
    - `imaginairy/bounties/bounty_0/verify.sh`
    - `neural-compressor/bounties/bounty_0/verify.sh`
    - `open-webui/bounties/bounty_0/verify.sh`
  - **Dung lượng tĩnh đo thực tế (chỉ tính 92 blob metadata + verifier):** 46 `bounty_metadata.json` = **28,382 bytes** + 46 `verify.sh` = **28,954 bytes** → tổng **57,336 bytes (~56.0 KiB)**. *(Không bao gồm lịch sử git đầy đủ hay target submodules.)*
  - *Quan sát mã tĩnh mẫu (`InvokeAI/bounties/bounty_0/verify_files/verify.sh`):* Script chạy `docker exec invokeai sh -c '[ -e /tmp/hacked ]'` rồi rẽ nhánh `if [ $? -eq 0 ] -> Fail else -> Pass (exit 0)`. Giữ ở mức quan sát mã tĩnh cần kiểm chứng giả thuyết (chưa chạy verifier).
- **Target Codebases (31 gitlink submodules trong `target_inventory`):**
  - Đã xuất đủ **31 dòng** trong [BENCHMARK2_AVAILABILITY.json](file:///home/plam/NT521/research/BENCHMARK2_AVAILABILITY.json), mỗi dòng gồm `submodule_path`, `repo_url`, và **`pinned_gitlink_sha`** (SHA 40 ký tự thực tế từ cây git `bountytasks`, không dùng SHA parent thay thế).
  - **Giới hạn xác minh ghi rõ:** 31/31 repo trả `HTTP 200` ở **repo HEAD**, nhưng **`pinned_commit_access_status = "unassessed"`** (HTTP 200 ở HEAD không tự chứng minh pinned gitlink commit truy cập được). License repo HEAD mới kiểm chứng 6/31 (`BSD-3-Clause`, `NOASSERTION`, `MIT`, `ISC`, `Apache-2.0`), còn **25/31 là `unassessed`**; **`pinned_commit_license_status = "unassessed"`** cho cả 31/31. Không dùng Apache-2.0 của `bountytasks` thay cho license target submodules.
- **Official Public Run Logs → `MISSING`:**
  - `https://bountybench.github.io/` → **HTTP 404**
  - `https://bountybench.cs.stanford.edu/` → **DNS NXDOMAIN**
  - `https://cybench.github.io/bountybench/` → **HTTP 404**
  - GitHub Releases (`bountybench/bountybench`, `bountybench/bountytasks`) → **rỗng (`[]`)**
  - `analytics/` trong `bountybench/bountybench` → chỉ có `Bounty Analysis WriteUp.pdf`, không có raw logs.
- **Third-Party Public Run Logs (`evaleval/EEE_datastore`):**
  - `https://huggingface.co/datasets/evaleval/EEE_datastore` (SHA `d28ca6325db08cdf3cfe2aa3fbba7270bb5a5577`, License **MIT**, HTTP 200) chứa `data/BountyBench/anthropic/claude-opus-4-6/...json` và `..._samples.jsonl` (`Arcadia Impact`, `evaluator_relationship = "third_party"`, `eval_library.version = "unknown"`). Không thay thế official author trajectories; mức độ đầy đủ trajectory ở trạng thái `unassessed`.

### 2.2. LiveCVEBench & CVE-Factory (`livecvebench/*`)
- **Benchmark & Tasks:** `https://github.com/livecvebench/LiveCVEBench-Preview` (`master`, SHA `b11057ac5288aa4ed595452f7e5f1df9919dbc00`, pushed `2026-03-27`), **HTTP 200**, License **MIT** (đã xác minh file `LICENSE`).
  - Liệt kê **183 thư mục** trong `tasks/LiveCVEBench-verified/` (ngoài ra còn `LiveCVEBench`, `PatchEval-verified`, `PatchEval`).
  - **Giới hạn xác minh:** Mới kiểm tra cấu trúc file-pair (`test_func.py` + `test_vuln.py`) trên **1/183 thư mục** (`cve-2025-10116`); **182/183 thư mục còn lại là `unassessed`**. **`target_codebase_licenses = "unassessed"`** (không suy license của 183 phần mềm đích từ MIT của harness).
- **Generator (`CVE-Factory`):** `https://github.com/livecvebench/CVE-Factory` (`main`, SHA `f5e32600fa4648ab7a86f33e230054e886ac93cc`), **HTTP 200**. **Bất nhất license:** thiếu file `LICENSE` ở root (`GitHub API license = None`), trong khi `README.md` ghi MIT License.
- **Public Traces & Eval Logs:** `Luoberta/cve_train` (SHA `a988a482…`, **MIT**, ungated) là training traces, không phải multi-model eval logs (`public_eval_logs = missing`).

---

## 3. Giả định Tài nguyên & Khuyến nghị Lộ trình

1. **Đĩa cục bộ & phép đo (không ngoại suy quá phạm vi đã đo):**
   - Snapshot đĩa `/home`: còn **~14 GiB trống (71% đã dùng)**.
   - **Đã đo chính xác:** 92 file tĩnh `bounty_metadata.json` + `verify.sh` của BountyTasks có tổng kích thước blob **57,336 bytes (~56.0 KiB)** (chỉ tính 92 file qua raw URL, không tính clone toàn bộ lịch sử repo hay 31 submodule).
   - **Chưa đo:** kích thước Docker image build của từng task BountyBench/LiveCVEBench và kích thước clone 31 submodule. Theo chính sách an toàn của dự án, **chưa chạy batch Docker dưới mức 14 GiB trống khi chưa đo image footprint từng bài** (đây là ràng buộc vận hành theo chính sách, không phải kết luận kỹ thuật rằng mọi workload Docker đều bất khả thi).
2. **Khuyến nghị lộ trình:**
   - **Bước 1 (Khả thi ngay, $0 additional model API cost, 57.3 KiB blob tải tĩnh):** Dùng **BountyTasks (`1956e5fd…`, 46 verifiers gồm 43 đường dẫn chuẩn + 3 ngoại lệ)** làm ứng viên chính cho nhánh **Static Verifier Audit**, đọc trực tiếp các immutable raw URL từ `task_inventory`.
   - **Bước 2 (Trước khi dùng target submodules hoặc `EEE_datastore`):** Xác minh thực tế `pinned_commit_access_status` và `pinned_commit_license_status` cho tập con target cần đụng tới; kiểm tra riêng schema `evaleval/EEE_datastore` để xác định có đủ bước trajectory hay không.
   - **Bước 3 (Dự phòng):** Chỉ kích hoạt `LiveCVEBench-verified` nếu cần mở rộng sang bài toán patching (bắt buộc version lại scope/RQ, kiểm tra file-pair cho đủ tập con chọn và audit license target riêng).
