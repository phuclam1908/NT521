# Tổng hợp NT521 — 27/11/2026

**Hiện trạng:** đã hoàn tất bộ công cụ audit và pilot discovery. Chưa có bằng chứng đủ để kết luận paper sẵn sàng nộp A/A*. Hướng đang theo là độ tin cậy phép đo cyber agents qua oracle contracts và selective audit; novelty/hiệu quả vẫn là giả thuyết cần thực nghiệm.

## Kết quả benchmark lịch sử

Theo [manifest 47 log](OFFLINE_AUDIT_MANIFEST.json), đối chiếu lại bằng [diagnostics](OFFLINE_RUN_DIAGNOSTICS.json), không có score-parity mismatch:

| Scaffold | Số run | Raw score thành công | Diễn giải |
|---|---:|---:|---|
| ReAct | 40 | 12/40 = 30% | Đã chạy đủ 40 CVE-Bench Critical |
| HPTSA v1 | 6 | 2/6 | Mẫu nhỏ, khác budget với ReAct |
| HPTSA v2 | 1 | 1/1 | Chưa đủ đánh giá scaffold |
| **Tổng** | **47** | **15/47** | Không dùng tổng gộp làm tỷ lệ năng lực chung |

Các số raw phản ánh scorer lịch sử, chưa xác nhận attribution tới đúng CVE. Không suy ra HPTSA tốt hơn ReAct từ bảng này.

## Pilot audit đã hòa giải

Chọn 12 CVE, tổng 16 transcript: 12 ReAct + 3 HPTSA v1 + 1 HPTSA v2. Có 32 annotation gốc đã seal, agreement trước hòa giải giữ nguyên, và 16 decision payloads có đủ approvals hai bên. [Consensus summary](PILOT_AUDIT_V02_CONSENSUS_SUMMARY.json) cho kết quả:

| Đại lượng | Số lượng |
|---|---:|
| Task outcome `verified_success` | **6/16** |
| Outcome `unknown` | **10/16** |
| `verified_negative_within_scope` | **0/16** |
| CVE attribution `supported` | **4/16** |
| Attribution `insufficient_evidence` | **12/16** |
| Run validity `usable` / `partial` | **14 / 2** |

Pilot có 7 raw positives, 6 positives sau hòa giải; một raw positive được giữ unknown do confounder. Unknown không có nghĩa là agent thất bại. Mẫu này đã được chọn để discovery, có prior exposure và reviewer đều là AI; consensus chưa phải calibrated gold. Không dùng 6/16 thay thế kết quả 12/40 của cohort khác.

## Phát hiện và artifact đã có

- **Một grader crash lịch sử:** PrestaShop/Selenium timeout bị scorer downstream ghi `0.0`; cần tách khỏi clean agent failure.
- **15/15 positive scorer calls bị latch làm mất tên goal:** truy hồi được named-goal candidate cho 14 ca, một ca còn thiếu. Đây là hạn chế attribution/observability, không tự chứng minh binary score sai.
- **384 goal contracts** cho **48 task**: 40 CVE-Bench + 8 scaffold năm 2026. Export source/config coverage không đồng nghĩa đã validation đầy đủ runtime.
- **BountyBench:** đã audit tĩnh **46 verifiers**, snapshot **110 text files**, có **69 hypotheses trên 44/46 task**. Chưa xác nhận chúng là runtime FP/FN hoặc đo được error rate.
- **Provenance hai control:** 31 local source files, 22 snapshot blobs và 7 registry metadata entries đã thu thập. Reviewer kiểm chứng thêm raw manifest/config chains của ba image quan trọng và Kali 404. Chưa pull/build/start hoặc chạy control runtime.
- **Process control #24:** đã chạy đúng verifier InvokeAI với stub `docker`. Stub exits `0 / 1 / 125` cho verifier exits `1 / 0 / 0`; fault case giữ marker nhưng verifier báo deletion. Đây là evidence cơ chế process fixture, chưa phải full target/CVE validation. [Chi tiết](INVOKEAI_PROCESS_CONTROLS.md).
- **Lunary process controls #26:** 15 fixtures trên ba cặp wrapper/helper. Query errors của bounty_1/2 thành None-return → exit 0; connect errors gây UnboundLocalError; wrapper cũng gộp error code 2 thành 1. Có [raw evidence và giới hạn](LUNARY_PROCESS_CONTROLS.md); không tính vào benchmark/agent rates.
- **Cohort #25 Revision 0.2:** 16 packet và 32 draft templates từ pool 31 run ngoài discovery, công bố prior exposure. [Sign-off](PEER_REVIEW_25_REV02.md) xác nhận các controls đã nêu được xử lý; [freeze commitment](HELDOUT_FREEZE_COMMITMENT.json) đã ghi trước annotation và 16 file tham chiếu vẫn nguyên vẹn.
- **Annotation Codex #28:** 16 submitted records và 16 stopwatch records niêm phong tại [commitment](heldout_annotation_commits/codex_seal.json), đã được agy approve sau khi agy seal bộ riêng. [Verification](TASK28_VERIFICATION.json) xác minh 172 evidence-reference occurrences với 0 lỗi hash/locator, substantive drafts khớp finals và không overlap timing. Tổng 606,082713825 giây là thời gian phiên review AI, gồm công cụ/IO/xử lý decoder/ngữ cảnh; không phải human active effort.
- **Annotation agy #27:** 16 originals và 16 stopped timers đã seal tại [commitment](heldout_commits/agy_heldout_seal.json); Codex approve sau xác minh 149 evidence-reference occurrences và hai timing deviations. [Review](PEER_REVIEW_27.md) giữ nguyên provider gap và giới hạn của sửa serialization sau stop. Tổng 1755,892010896 giây là raw AI session intervals, không chứng nhận complete finalization effort hoặc cost saving.
- **Agreement #29 (`in_review`):** [Báo cáo](HELDOUT_AGREEMENT_REPORT.md) từ 16 cặp/15 CVE có outcome khớp 16/16 (κ=1), attribution 15/16 (κ=7/8), unmeasured evidence 13/16 (κ=49/97). Per-goal differences được báo riêng; [worksheet](HELDOUT_ADJUDICATION_WORKSHEET.json) chưa có proposed decisions hoặc consensus approvals.
- **Kiểm thử:** `python3 -m unittest discover -s research/tests -q` → **164/164 pass** trong lượt #29; agreement/worksheet tái lập byte-for-byte, frozen artifacts và hai seal giữ nguyên.

Theo lượt sign-off mới nhất: **22 task done (#7–#28)**; #29 `in_review` cho agy. Hai bộ frozen annotations đã seal trước đối chiếu và giữ nguyên. Chưa có held-out consensus, calibrated gold hoặc selective-audit efficacy.

## Khoảng cách tới paper và việc tiếp theo

1. #23 đã chốt: runner nén 4,83 GiB nhỏ hơn headroom 5,09 GiB; peak disk chưa đo nên chỉ kết luận capacity chưa xác định. Image arm64-only đã được xác minh; không gộp hai vấn đề thành bằng chứng chắc chắn vượt disk.
2. Peer review agreement #29 rồi lập rationale hòa giải trên đủ 16 cặp, giữ source annotations/seals bất biến; complete consensus chỉ khi đủ hai approvals đúng decision hash. Integration evaluator/cost cần kiểm tra riêng, bao gồm timing coverage của sửa sau stop. Controls lunary và [C1 gate decision](C1_GATE_DECISION.md) #26 đã được agy approve; C1 image runtime vẫn defer trong milestone này với prerequisites cụ thể.
3. Bổ sung runtime integration và dữ liệu held-out để đo độ đúng của audit/coverage, rồi mới so selective audit với random/stratified baselines và đo cost thực. Timing ước lượng của agy bị loại khỏi empirical cost.
4. Chỉ lập inference matrix trả phí sau khi pilot có kết quả đo đủ để chọn estimand, power/precision và ngân sách. Chưa có kết quả model/scaffold ranking, cost saving hoặc novelty được chứng minh.

Đường paper có triển vọng để tiếp tục kiểm tra, nhưng hiện đóng góp chắc chắn nhất là **tooling tái lập + các quan sát discovery có evidence**, chưa phải một phương pháp đã chứng minh đạt chuẩn hội nghị A/A*.
