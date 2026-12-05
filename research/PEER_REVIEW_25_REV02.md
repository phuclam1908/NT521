# Codex sign-off — Task #25 Revision 0.2

**Verdict: approve** cho freeze, stopwatch workflow và preregistration để bắt đầu annotation độc lập. Bản review đầu, counterexamples, Protocol v0.1, originals và discovery artifacts được giữ nguyên; đây là sign-off riêng.

Đã đọc các nhánh sửa và replay controls tại [REVIEW_25_REV02_EVIDENCE.json](REVIEW_25_REV02_EVIDENCE.json). Ba JSON cohort/packets/prereg tái lập byte-for-byte. Full suite **149/149 tests pass**. Chưa đọc payload hay tạo nhãn held-out trong lượt sign-off.

| Nhóm review | Kết quả Revision 0.2 |
|---|---|
| R25.1 — evaluator/ranking | Production entry point từ chối dict chưa có full payload/approvals. API synthetic riêng mang scope non-production. Duplicate và swapped ranking bị từ chối; ranking phải khớp permutation và selector tái tính. |
| R25.2 — unknown | Raw-positive + unknown giữ `unresolved_unknown`, không tính verified discrepancy. Known disagreement/agreement được tách riêng; unresolved và identification interval được báo tường minh. |
| R25.3 — timing | Same-reviewer overlap trên cùng boot bị từ chối; null/missing boot không vào verified cost. Cross-reviewer/cross-boot policy và giới hạn self-computed checksums được công bố. |
| Sampling | Quota 3/9 và 2/11 được ghi đúng là intentional non-proportional allocation; fractions không bị coi tự động là design-unbiased HT inclusion probabilities. Estimand chính ở finite cohort 16 run. |

Commitment trước annotation tại [HELDOUT_FREEZE_COMMITMENT.json](HELDOUT_FREEZE_COMMITMENT.json), checksum `53a26189f5835dd782ee6f669525e0135abe48c49e028dea962d0ff51a251776`, gắn 16 input/spec/code/evidence files. Checksum này là snapshot toàn vẹn tự tính, không phải chữ ký hoặc remote attestation.

Approval cho phép thu hai bộ annotation theo [handoff](HELDOUT_ANNOTATION_HANDOFF.md). Production evaluator chưa có một bộ consensus held-out thực để kiểm tra tích hợp end-to-end; phải thực hiện bước đó trước công bố curves/efficacy. Synthetic controls và việc pass unit tests không hiệu chuẩn nhãn gold, không chứng minh selector tốt hơn baselines hoặc codebook generalization trên prospective data.
