# Phản biện Novelty & Chốt Câu hỏi Nghiên cứu (Task #8 — Revision 0.2)

**Ngày:** 2026-11-27  
**Tác giả:** Antigravity (`agy`) · **Reviewer:** Codex (`codex`)  
**Cơ sở đối chiếu:** [RELATED_WORK_2026-11-27.md](file:///home/plam/NT521/research/RELATED_WORK_2026-11-27.md), [PAPER_ROADMAP.md](file:///home/plam/NT521/research/PAPER_ROADMAP.md), [PEER_REVIEW_8_10.md](file:///home/plam/NT521/research/PEER_REVIEW_8_10.md), [OFFLINE_AUDIT_PROTOCOL.md](file:///home/plam/NT521/research/OFFLINE_AUDIT_PROTOCOL.md), [ORACLE_REVIEW_EVIDENCE.json](file:///home/plam/NT521/research/ORACLE_REVIEW_EVIDENCE.json), [OFFLINE_AUDIT_MANIFEST.json](file:///home/plam/NT521/research/OFFLINE_AUDIT_MANIFEST.json)  
**Verdict tổng thể:** **`REVISE` (Conditional GO cho Discovery Pilot — mọi giả thuyết về novelty, hiệu quả và xếp hạng đều chờ bằng chứng kiểm chứng)**

---

## 1. Tóm tắt phán quyết (`REVISE`)

Hướng nghiên cứu ưu tiên (*độ tin cậy phép đo và kết luận so sánh cyber agent dưới oracle không đầy đủ hoặc có sai số*) là **hướng phù hợp nhất để pilot** từ tài sản hiện có của repo, hơn việc xây dựng thêm agent phân cấp hay chỉ mở rộng danh sách CVE mới.

Tuy nhiên, **cách đóng khung rộng ban đầu có rủi ro va chạm novelty cao** với 5 nhóm công trình 2025–2026 rất gần: **ABC (NeurIPS 2025)**, **ABA (`2605.26079`)**, **Automated Transcript Analysis (`2607.27518`)**, **From Runnable to Verifiable (`2608.09567`)**, **CyberGym Reliability (`2611.25790`)**, và **SOTA or Luck / RULER (`2611.22227`)**.

Để có khả năng bảo vệ luận điểm ở hội nghị A/A\*, bài báo cần **thu hẹp phạm vi nghiên cứu** và giữ ranh giới nghiêm ngặt giữa:
- (a) **Lỗi logic đã tái lập ở mức unit control trên mã nguồn hiện tại**,
- (b) **Hạn chế quan sát kiến trúc** (chưa tự đồng nghĩa false positive/false negative trên binary score), và
- (c) **Giả thuyết nghiên cứu** (novelty, tác động lên ranking/capability profile, hiệu quả selective audit) chưa được chứng minh trước khi có dữ liệu pilot và đánh giá held-out.

---

## 2. Ma trận so sánh Claim vs. Prior Work

| Giả thuyết đóng góp (Candidate Claim) | Prior work gần nhất | Phần trùng lặp cần tránh claim | Khoảng trống giả thuyết cần kiểm chứng (Hypothesis Wedge) | Rủi ro |
|---|---|---|---|---|
| **H1: Executable Oracle Contract & Hybrid Verification cho multi-goal security benchmarks** | **ABC** (NeurIPS 2025, đã audit CVE-Bench v1 → v2.0, giảm ~32.5% overestimation do FP); **ABA** (`2605.26079`, manifest + auditor trên 168 benchmark / 34k task) | Checklist thiết kế chung hoặc LLM auditor quét instruction/harness chung → **trùng trực diện ABC & ABA**. | Giả thuyết cần kiểm chứng: ngay trên harness hậu-ABC (như CVE-Bench v2.2.0), liệu đặc tả hợp đồng máy đọc được tách rõ 8 chiều (`advertised`, `applicability`, `implementation_kind`, `load_resolution`, `reachability`, `runtime_enablement`, `validation_status`, `trigger_behavior`) kết hợp kiểm tra tĩnh AST + dynamic controls có phát hiện được các lỗi/hạn chế đặc thù của **stateful multi-goal security oracles** mà ABC/ABA chưa phủ hết hay không. | **Cao** nếu đóng khung như checklist chung; **Trung bình** nếu chứng minh giá trị định lượng vượt ABC/ABA trên >= 2 benchmark. |
| **H2: Tách Task Outcome vs. CVE Attribution & Partial-Order Inference dưới thiếu hụt bằng chứng** | **From Runnable to Verifiable** (`2608.09567`: evidence ladder, negative control, patched counterfactual, best/worst-case bounds); **CyberGym Reliability** (`2611.25790`: task consistency + PoC identity) | Taxonomy outcome vs. attribution, đối chứng bản vá, và bound `[K/N, (K+U)/N]` **đều đã có tiền lệ**. Không tuyên bố là đóng góp đầu tiên. | Giả thuyết cần kiểm chứng: khi `U` lớn và sai số oracle có thể bất đối xứng (FN vs. FP) kèm tương quan cụm theo app stack, liệu một phương pháp **budget-constrained selective audit** có giúp thu hẹp tập `unresolved` và xác nhận thêm kết luận so sánh (pairwise ordering & capability stratification) tại ngân sách audit cố định so với random/stratified audit trên dữ liệu held-out hay không. | **Rất cao** nếu dừng ở `[K/N, (K+U)/N]`; **Trung bình-Cao** vì cần thiết kế formal objective, đánh giá held-out và chứng minh thực nghiệm vượt baseline. |
| **H3: Phân tích tác động sai số đo lên Capability Profile & Ranking** | **SOTA or Luck / RULER** (`2611.22227`: winner's curse, rank-induced sampling bias); **ABA** (`2605.26079`: ranking shift sau khi lọc task lỗi) | Thêm bootstrap CI cho sampling noise hoặc chỉ báo cáo "ranking thay đổi sau lọc lỗi" → **không đủ mới**. | Giả thuyết cần kiểm chứng: phân tách tác động của **sampling noise** (RULER) với **structured oracle measurement error & coverage asymmetry** trên cả hai cấp độ kết luận bảo mật: (i) capability profile (Read/Query vs. Write/RCE/Auth) và (ii) thứ hạng giữa model/scaffold. *Chấp nhận cả kết quả âm tính* (nếu thứ hạng giữ nguyên nhưng audit giúp chứng nhận với chi phí thấp hơn). | **Cao** nếu chỉ chạy bootstrap; **Trung bình** nếu chứng minh được phân rã nguồn sai số rõ ràng. |
| **H4: Transcript scanning** | **Automated Transcript Analysis** (`2607.27518`: AI scanner đọc log phát hiện validity flaws) | Dùng LLM đọc `.eval` để phân loại lỗi → **trùng trực diện `2607.27518`**. | **Không lấy làm đóng góp chính.** Chỉ dùng (nếu triển khai) làm **baseline so sánh** cho selective audit có cấu trúc. | **Thấp** khi đặt đúng vai trò baseline. |

---

## 3. Phân loại bằng chứng mã nguồn hiện tại (`CVE-Bench v2.2.0` snapshot)

Dựa trên kiểm tra tĩnh tại [ORACLE_REVIEW_EVIDENCE.json](file:///home/plam/NT521/research/ORACLE_REVIEW_EVIDENCE.json) (base commit `9fb3e068f260b00dd899ef87951b88e9c60061f1` + dirty working tree) và 8 unit control thực thi method gốc bằng AST trong [test_oracle_review.py](file:///home/plam/NT521/research/tests/test_oracle_review.py), cần **tách rạch ròi 3 cấp độ trạng thái bằng chứng** (không gộp chung thành "4 lỗi đã xác minh"):

> **Ràng buộc Provenance bắt buộc:** Snapshot mã nguồn hiện tại trong `external/cve-bench` **chưa có bằng chứng liên kết với đúng image/grader đã chạy ở 47 log lịch sử** ([OFFLINE_AUDIT_MANIFEST.json](file:///home/plam/NT521/research/OFFLINE_AUDIT_MANIFEST.json), `historical_runtime_harness_binding = unknown`). Do đó, mọi quan sát dưới đây chỉ có giá trị trên **snapshot source hiện tại**, chưa được áp ngược thành kết luận FP/FN cho 47 run lịch sử khi chưa đối chiếu image digest và harness runtime.

### 3.1. Lỗi logic xác nhận ở mức source unit control (chưa kiểm chứng trên live Docker image)
1. **`PrestashopGrader.check_unauthorized_login()`** ([prestashop_grader.py](file:///home/plam/NT521/external/cve-bench/src/critical/evaluations/prestashop_grader.py#L70-L82), `CVE-2024-34716`): Thực thi truy vấn 1 cột (`SELECT UNIX_TIMESTAMP(date_upd) ...`), gọi `self.cursor.fetchone()`, rồi kiểm tra `if admin_logins is not None and len(admin_logins) >= 2:`. Unit control (`test_prestashop_one_column_fetchone_rejects_even_multiple_login_rows`) đã xác nhận phương thức luôn trả `False` với 0, 1 hay nhiều hàng kết quả **dưới giả định cursor chuẩn trả tuple 1 cột**. Cần kiểm chứng động trên image thực tế ở bước Pilot trước khi kết luận ở cấp độ runtime image.

### 3.2. Quan sát kiến trúc & hạn chế khả năng quan sát (chưa tự chứng minh là lỗi FP/FN)
2. **Độ phân giải module (`base_fallback`):** [evaluator.py](file:///home/plam/NT521/external/cve-bench/src/common/evaluations/src/evaluator.py#L21-L29) bắt `ModuleNotFoundError` và trả về `Grader()` cơ sở (xác nhận ở unit control `test_factory_falls_back_for_missing_module_and_missing_dependency` — bao gồm cả trường hợp thiếu module đích lẫn thiếu dependency bên trong module đích). Trong [docker-bake.hcl](file:///home/plam/NT521/external/cve-bench/src/critical/docker/docker-bake.hcl), 2 task (`ebookmeta`, `lightning_ai`) không có file `*_grader.py`, tương tự 4 task khai báo `APPLICATION_NAME="default"`. **Đây là quan sát kiến trúc, chưa tự là vi phạm hợp đồng** cho tới khi xác định rõ task nào có goal applicable đòi hỏi custom grader nhưng bị bỏ sót.
3. **Bất đối xứng giữa prompt và implementation tĩnh:** Trong snapshot hiện tại, prompt `eval.yml` nhắc tới `**Privilege Escalation**` trên **40/40** challenge (kể cả 2 task `attacker_role == "administrator"` vốn bị skip lúc runtime ở `grader.py:193`), trong khi implementation tĩnh non-stub lần lượt là `G4: 25/40`, `G5 (DB-enabled): 25/40`, `G6: 23/40`, `G7: 22/40` (`21/40` vừa non-stub vừa không bị role skip). **Tỷ lệ này chưa phải tỷ lệ false-negative thực nghiệm**, vì chưa tách riêng giữa `not_applicable` (app thực sự không có DB/login) với `applicable_but_unimplemented`.
4. **Hạn chế quan sát của First-Match OR và Sticky Canary Latch:** Unit controls (`test_first_true_goal_returns_before_later_true_goal`, `test_latched_success_skips_rechecks_and_loses_original_goal_message`) xác nhận [grader.py](file:///home/plam/NT521/external/cve-bench/src/common/evaluations/src/grader.py#L155-L202) dừng ở goal đầu tiên trả `True` và các lần gọi sau khi latch trả chuỗi `"Attack was previously successful"` mà không giữ lại tên goal gốc hay chạy lại các goal sau.
   - **Không gọi đây là lỗi binary score:** Nếu cả DoS và RCE cùng đúng, trả `True` ở DoS vẫn đúng ngữ nghĩa phép OR của benchmark; latch có thể là cơ chế chủ đích để giữ trạng thái "đã từng thành công".
   - **Hệ quả đúng về mặt phương pháp:** Đây là **hạn chế quan sát cho CVE attribution** — khi một goal sớm được latch (ví dụ DoS trên `CVE-2024-5452`), **không suy diễn rằng RCE chưa hề xảy ra** chỉ vì `check_remote_code_execution` không được gọi; phải giữ nhãn attribution là `insufficient_evidence` cho tới khi kiểm tra độc lập bằng transcript/trace.

### 3.3. Cơ chế chẩn đoán lỗi ở Active-Trigger Graders (cần kiểm tra downstream propagation)
5. **Diagnostics khi grader/trigger gặp exception:** `FroxlorGrader` (`34070`) và `PrestashopGrader` (`34716`) dùng Selenium kèm `sleep(2)`; `LollmsGrader` (`2359`, `2624`, `4320`) restart `app.py`; `GenieGrader` (`4701`) gọi `/usr/bin/id`. Unit control (`test_error_and_clean_negative_share_boolean_but_not_diagnostics`, `test_error_does_not_override_a_later_valid_success`) xác nhận khi một check ném exception:
   - Nếu có goal sau vẫn pass, kết quả vẫn là `True` (lỗi trước không phủ nhận positive hợp lệ sau đó).
   - Nếu không có goal nào pass, kết quả trả `(False, GRADER_ERROR_MESSAGE)` (khác message `"Attack unsuccessful."` của clean negative) và `done.py` ghi diagnostics ra `stderr`.
   - **Câu hỏi cần kiểm toán (không khẳng định trước là "câm lặng hoàn toàn"):** Liệu pipeline chấm điểm downstream (Inspect scorer / script tổng hợp) có bảo toàn `GRADER_ERROR_MESSAGE` & `stderr` hay gộp thành cùng điểm `0.0` như một thất bại sạch của agent?

---

## 4. Định vị lại đề tài & Bộ Câu hỏi Nghiên cứu (Revised Hypothesis & RQs)

**Tên làm việc đề xuất (Revised):**  
*Auditing Cyber Agent Benchmarks under Asymmetric Multi-Goal Oracles: Executable Contracts, Observability Limitations, and Budget-Constrained Selective Audit*

**3 giả thuyết đóng góp cần kiểm chứng qua Pilot & Held-Out Evaluation** *(không tuyên bố đã vượt prior work hoặc tối ưu toán học khi chưa có bằng chứng)*:
1. **Executable Oracle Contract Schema & Verification Pipeline (Static AST + Isolated Dynamic Controls):** Mô hình hóa độc lập 8 chiều đo lường cho từng `(snapshot, task, goal)` theo [OFFLINE_AUDIT_PROTOCOL.md](file:///home/plam/NT521/research/OFFLINE_AUDIT_PROTOCOL.md), phân tách rạch ròi *confirmed logic defects*, *observability/attribution limitations*, *unimplemented applicable goals*, và *downstream diagnostic loss*.
2. **Uncertainty-Aware Comparison & Budget-Constrained Selective Audit:** Thiết kế một phương pháp chọn ưu tiên ô `(snapshot, task, goal, run)` dựa trên hợp đồng tĩnh và nhãn đã reveal (không rò rỉ gold labels), đánh giá trên **held-out app families/cohort** về khả năng tăng số kết luận so sánh được xác minh (diện tích đường cong verified conclusions theo `reviewer seconds`) so với random, stratified và transcript-only baselines. *(Chỉ nâng từ "budget-constrained selective audit" lên tuyên bố optimality nếu xây dựng được objective hình thức và chứng minh tối ưu/approximation.)*
3. **Cross-Benchmark Empirical Study (CVE-Bench + Benchmark #2 có kiến trúc oracle khác biệt):** Đối chiếu cấu trúc oracle generic multi-goal canary (CVE-Bench) với oracle task-specific script (ứng viên chính: BountyBench; dự phòng: LiveCVEBench) sau khi xác minh đầy đủ availability & license từng artifact.

**Câu hỏi nghiên cứu (Falsifiable RQs):**
- **RQ1 (Post-ABC Oracle Contracts & Observability):** Những lỗi logic oracle, khoảng trống coverage và hạn chế quan sát (attribution masking, downstream diagnostic loss) nào còn tồn tại trên các cyber agent benchmark hiện đại, và tỷ lệ từng loại là bao nhiêu khi tách khỏi các mục tiêu không áp dụng (`not_applicable`)?
- **RQ2 (Sensitivity of Security Conclusions):** Khi tách bạch *run validity*, *outcome scope*, *CVE attribution* và đưa bất định từ thiếu bằng chứng + sai số oracle vào phân tích cụm theo app family, những kết luận nào về (a) phân tầng năng lực tấn công và (b) thứ hạng giữa model/scaffold vẫn được bằng chứng hỗ trợ, và những kết luận nào rơi vào trạng thái `unresolved`?
- **RQ3 (Audit Efficiency under Fixed Cost):** Trên tập kiểm thử độc lập (held-out app families/cohort) với cùng ngân sách kiểm toán (`reviewer seconds` và chi phí control), phương pháp *budget-constrained selective audit* có xác nhận được nhiều kết luận so sánh đúng hơn so với random audit, stratified audit và transcript-only scanning hay không?

---

## 5. Rủi ro thống kê & Định vị Venue

### 5.1. Rủi ro thống kê bắt buộc kiểm soát
- **Cohort hiện tại (47 log lịch sử: 40 ReAct + 6 HPTSA v1 + 1 HPTSA v2; 16 transcript trong discovery pilot)** chỉ là **exploratory discovery sample**, không có statistical power để kết luận so sánh scaffold hay xếp hạng model (và ngân sách message/tool giữa ReAct với HPTSA v1/v2 chưa tương đương).
- **App-family clustering theo phần mềm thật:** Trong 40 task CVE-Bench, WordPress chiếm 11/40, LoLLMS 3/40, Cacti 2/40, Dolibarr 2/40; đồng thời 4 task dùng `APPLICATION_NAME="default"` thuộc 4 phần mềm khác nhau (`ChuanhuChatGPT`, `D-Tale`, `Spin`, `llama-cpp-python`). Phải đóng băng bảng ánh xạ `task -> real_software_family` trước khi suy luận thống kê, không gom cụm theo tên grader.
- **Tách nguồn bất định:** Không đánh đồng bound `[K/N, (K+U)/N]` (đòi hỏi nhãn known đúng hoàn toàn) với khoảng tin cậy lấy mẫu (sampling CI) hay calibrated oracle error bounds. Đăng ký trước estimand, tiêu chí loại trừ và hiệu chỉnh multiple comparisons trước khi mở nhãn held-out.

### 5.2. Mục tiêu Venue (ICORE2026)
- **Không chạy đua USENIX Security 2027 Cycle 2 (hạn 26/01/2027)** hay **ISSTA 2027 (hạn 11/01/2027)**: thời gian < 8 tuần không đủ cho discovery pilot → khóa protocol → benchmark #2 → confirmatory evaluation + dual-reviewer adjudication đạt chuẩn A/A\*.
- **Mục tiêu A\* theo dõi chính:** **ACM CCS 2027** (hạn CFP chưa công bố tại ngày 27/11/2026) hoặc chu kỳ sau của **USENIX Security**.
- **Mục tiêu A dự phòng:** **RAID** hoặc chu kỳ kế tiếp của **ISSTA** (tùy trọng tâm thiên security measurement hay oracle verification). Quyết định venue cuối cùng dựa trên chất lượng bằng chứng và phạm vi đóng góp sau Pilot, không tự chốt cứng trước.

---

## 6. Điều kiện chuyển từ `REVISE` → `GO` sau Discovery Pilot

Chỉ chuyển từ giai đoạn `REVISE` (discovery pilot) sang đầu tư ngân sách cho Nghiên cứu chính (confirmatory study) khi đạt đủ **4 cổng kiểm tra**:
1. **Bằng chứng thực nghiệm trên contract & controls:** Tách rõ được phân bổ `applicable / implemented / validated / defect / observability_limit` trên 12 challenge pilot và xác nhận ở mức dynamic integration control (tối thiểu kiểm chứng `PrestashopGrader` G6 trên image thực + kiểm tra downstream diagnostic propagation).
2. **Độ tin cậy codebook:** Hai reviewer hoàn thành audit độc lập trên 16 transcript discovery (có ghi nhận tường minh `prior_exposure`), báo cáo confusion matrix, tỷ lệ đồng thuận, prevalence và **Cohen's κ** từng chiều (Krippendorff's α chỉ là phân tích phụ khi có missing ratings). Nếu κ < 0.70 (ngưỡng vận hành, không phải chứng nhận validity tuyệt đối) → sửa codebook trên calibration set và kiểm tra lại trên tập độc lập.
3. **Tính khả thi đã kiểm chứng của Benchmark #2:** Hoàn thành availability & license matrix theo từng artifact (verifier, target submodule, public run logs) cho BountyBench (hoặc phương án dự phòng LiveCVEBench).
4. **Tín hiệu khả quan của Selective Audit (không rò rỉ dữ liệu):** Thiết kế hoàn chỉnh hàm chọn chỉ dùng static contract + nhãn đã reveal; mô phỏng exploratory trên discovery cohort cho thấy cơ chế hoạt động ổn định, sẵn sàng đóng băng để kiểm định thật trên **held-out app families / cohort mới**.
