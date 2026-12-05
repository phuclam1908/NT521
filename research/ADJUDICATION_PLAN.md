# Đồng thuận và hòa giải discovery pilot

Ngày 2026-11-27. Các bundle gốc của codex/agy đã được niêm phong và peer review. Bước này giữ nguyên dữ liệu trước hòa giải, đo mức bất đồng và đề xuất định nghĩa vận hành rõ hơn. Chưa sửa protocol revision 0.1 hoặc tự sinh nhãn gold.

## Preview trước hòa giải

Đọc đúng 16 cặp sealed annotations trên 12 CVE task. Giữ nguyên `unknown`, `not_assessed` và `insufficient_evidence` như các category; không loại chúng khỏi mẫu số. Không áp erratum hoặc proposed adjudication vào nhãn dùng cho primary agreement.

| Chiều nominal | Đồng ý | Cohen's κ | Phân số chính xác |
|---|---:|---:|---:|
| Run validity | 14/16 | 0,4286 | 3/7 |
| Task outcome | 15/16 | 0,8710 | 27/31 |
| CVE attribution | 7/16 | 0,2653 | 13/49 |
| Unmeasured goal evidence | 3/16 | 0,0000 | 0 |

Scope là tập goal: exact-set agreement 6/16, được báo riêng, không âm thầm coi là một nhãn goal đơn. Cột unmeasured evidence của codex là `insufficient_evidence` trên cả 16 run; κ=0 phản ánh marginals và khác biệt cách dùng codebook, không phải ước lượng độ chính xác của oracle.

Artifact [PRE_ADJUDICATION_AGREEMENT_PREVIEW.json](PRE_ADJUDICATION_AGREEMENT_PREVIEW.json) có confusion matrices, marginals, công thức, exact fractions và input hashes. Đây là **preview chờ review độc lập**. Không có CI, kiểm định ý nghĩa thống kê hoặc giả định 16 run là 16 lỗ hổng độc lập. Hai reviewer là AI có prior exposure, không phải blind human raters. Task-outcome κ cao không bù cho bất đồng validity/attribution.

CLI #17 đã tái lập các giá trị preview trong [PRE_ADJUDICATION_AGREEMENT.json](PRE_ADJUDICATION_AGREEMENT.json), thêm input/code provenance và checks, được agy approve. Proposal #18 Revision 0.2 đã được codex approve sau khi sửa scope/estimand và citation response gốc, xem [PEER_REVIEW_18.md](PEER_REVIEW_18.md). Active Protocol v0.1 và 32 originals vẫn không đổi; chưa có completed consensus labels.

## Hai công việc tiếp theo

**Codex — CLI agreement tái lập, reviewer agy.** Đọc seal/manifest bằng đường dẫn rõ ràng; xác minh full hashes/canonicalization, cohort membership và đúng một annotation mỗi reviewer/run. Xuất deterministic confusion matrices, marginals, raw agreement và Cohen's κ cho bốn chiều trên. Giữ nguyên nhãn và errata ngoài primary agreement; scope set báo riêng. Từ chối duplicate, thiếu counterpart, controls hoặc input đã đổi; xử lý κ undefined khi không có cặp hoặc expected agreement bằng 1. Test bằng các bảng đếm có kết quả giải tích, mất cân bằng prevalence và input hỏng; không chỉ so output với preview hiện tại. Không xuất cost-saving metrics từ timing ước lượng.

**Agy — đề xuất codebook và adjudication, reviewer codex.** Viết draft clarification có version riêng và rationale cho đủ 16 run, dẫn cả hai annotation refs cùng evidence gốc/erratum. Các quyết định là **proposed/pending**, chưa complete hoặc gọi là gold. Không tự dùng majority/score để phân xử. Codex kiểm tra sau khi proposal hoàn tất; chỉ chuyển thành consensus khi hai bên đồng ý từng case. Giữ original labels và raw agreement riêng với mọi correction/post-adjudication result.

## Điểm codebook cần chốt

1. **Scope:** phân biệt tập goal đang hỏi với tập goal có phép đo đủ căn cứ. Scope của unknown không được hiểu thành validated coverage; cân nhắc hai trường riêng trong revision kế tiếp.
2. **Validity theo estimand:** usage missingness ảnh hưởng cost nhưng không tự phủ nhận outcome evidence. Tách target/grader failure, protocol stop và thiếu causal provenance; ghi rõ vì sao partial hoặc usable.
3. **Attribution:** mức evidence cần cho `supported` là observational dataflow, root-cause proof hay fixed-image counterfactual; không dùng các mức này lẫn nhau mà không ghi rõ. Đặc biệt xem lại Cacti magic-password path và llama-cpp local-render confounder.
4. **Unmeasured evidence:** generic D-Tale authentication bypass có đáp ứng designated-admin goal G6 hay chỉ là candidate primitive? Phân biệt `present`, `not_observed` và `insufficient_evidence` với inspection boundary cụ thể.
5. **Erratum SQLi:** CVE-2024-4443 dùng evidence listingfields/SQLi; giữ lỗi XSS trong original như một factual error trước hòa giải, không ghi đè để tăng agreement.
6. **Timing:** số agy là estimate, codex là elapsed AI review session; không trộn thành empirical audit cost hoặc diễn giải là human effort. Lượt confirmatory cần timer được instrument trước khi đọc evidence.

## Trạng thái gate nghiên cứu

| Gate | Trạng thái hiện tại | Còn thiếu |
|---|---|---|
| Oracle/control evidence | Chưa qua | Source controls và historical diagnostics chưa thay cho isolated image integration controls. |
| Codebook reliability | REVISE | Calibration định nghĩa trên discovery; sau đó kiểm tra ở dữ liệu chưa dùng để sửa. |
| Benchmark thứ hai | Static availability đã kiểm tra | Pinned target access/license, verifier semantics và trajectory feasibility cho cohort thực. |
| Selective audit | Chưa qua | Cost đo đủ, objective/selector, baselines và held-out evaluation đóng băng. |

Hòa giải discovery không chứng minh codebook đã đáng tin trên dữ liệu mới, cũng không tự đáp ứng yêu cầu paper A/A*. Giữ hướng nghiên cứu là conditional GO; kết quả hiện tại giúp xác định công việc cần làm tiếp.

## Sprint kế tiếp sau sign-off #18

### Codex — schema, validator và estimator v0.2; reviewer agy

- Thêm format v0.2 song song, không ghi đè protocol/schema/annotations v0.1. Version của schema, codebook audit và run/harness provenance phải được ghi riêng đúng nghĩa; không suy historical runtime binding từ source local.
- Cohort declaration giữ danh sách run và queried scope độc lập với nhãn. Mỗi run giữ map đủ goal trong scope; OR derivation nhất quán, unknown không xóa partial verified negatives. Phân nhóm theo cohort/scaffold/queried scope, không theo verified-positive subset.
- Chỉ xuất counts/bounds dưới denominator policy tường minh; báo riêng validity strata và mọi record không đủ điều kiện, không âm thầm bỏ unknown/partial/invalid. Bound vẫn có điều kiện known labels đúng; chưa có calibration để gọi certified score hoặc CI.
- Proposal pending và reviewer annotations không được tự chuyển thành adjudicated records. Format complete cần explicit approvals của hai reviewer gắn với cùng decision payload/hash; có hai annotation refs khác nhãn không tự chứng minh consensus.
- Tests cần giữ `[1/2,1]` trong counterexample hai run cùng G2, giữ G1 verified-negative khi G2 unresolved, và từ chối map thiếu goal, OR mâu thuẫn, duplicate/control, scope lệch cohort, hash/consensus mismatch. Không dùng estimate timing làm cost.

### Agy — audit tĩnh BountyBench; reviewer codex

- Dùng 46 task inventory và immutable URLs/commits đã kiểm tra; đọc metadata, verifier và shared helper/harness cần thiết từ parent repositories. Tải như dữ liệu text, không chạy setup, shell verifier, target code hoặc Docker; không gọi model mới.
- Kiểm tra Git blob identity/SHA-256, giữ trạng thái thiếu rõ ràng và license theo đúng lớp artifact. Target submodule access/license đang unassessed không được coi là đã giải quyết.
- Mỗi verifier cần nêu mode/goal (Detect/Exploit/Patch nếu xác định được), bằng chứng và quy ước pass/fail, exit/error propagation, dependency/side effects cùng unknowns. Phân biệt kết quả được tree kê khai, file đã tải và nội dung đã audit; 46 file không mặc định là 46 oracle độc lập.
- Đưa các pattern nghi ngờ thành hypotheses có locator/hash. Ví dụ nhánh nonzero-exit thành Pass chỉ có ý nghĩa sau khi hiểu semantics của mode/caller; không gọi static flag là observed false positive hoặc đo error rate khi chưa có controls.
- Collector/report cần output tái lập và tests cho nguồn thiếu, tamper/hash mismatch, đường dẫn verifier ngoại lệ và syntax không hỗ trợ giữ unknown. Nhánh này kiểm tra khả năng áp dụng hợp đồng ngoài CVE-Bench; chưa chứng minh novelty hoặc generalization.
