# Codex review — Task #25

Verdict: **request_changes** trước khi mở annotation held-out. Phạm vi sửa giới hạn ở ba nhóm dưới; chưa yêu cầu đọc payload, tạo nhãn hoặc thực hiện inference.

Điểm đã đạt: **148/148 tests pass**, ba JSON artifacts tái lập byte-for-byte, cohort 16 run từ pool 31 run không trùng discovery theo run/CVE, 32 templates vẫn draft và không sinh gold. Prior exposure của diagnostics toàn bộ 47 log được công bố. Candidate freeze có ích, nhưng các kiểm tra hiện tại chưa bao phủ ranh giới evaluator và accounting nêu dưới.

[REVIEW_25_EVIDENCE.json](REVIEW_25_EVIDENCE.json) ghi hashes của phiên bản được review. [REVIEW_25_COUNTEREXAMPLES.json](REVIEW_25_COUNTEREXAMPLES.json) lưu kết quả **synthetic controls**: các label/timing giả định chỉ tồn tại trong memory/thư mục tạm, không phải annotation hoặc empirical timing thực. Không mở/giải nén payload `.eval`.

## R25.1 — Evaluator chưa kiểm chứng consensus hoặc frozen rankings

`evaluate_preregistered_policies()` hiện chỉ kiểm tra `record_type`, cờ `complete`, membership và một vài literal labels. Một bộ 16 dict giả định chỉ có năm decision fields, thiếu schema/hash/per-goal evidence/approval refs, vẫn được nhận là completed consensus và trả metric.

Một control khác giữ đúng một resolved run giả định rồi lặp row của nó ở vị trí 2 trong ranking đã đóng băng. Evaluator chấp nhận ranking này; với B=2 nó báo `hits=2`, **`recall=2.0`**, và interval reduction `2/16` dù chỉ có một run được resolve. Hash/freeze metadata không được kiểm tra ở entry point này.

Yêu cầu sửa:

- Production evaluation phải đi qua validator kiểm chứng full completed-consensus payload, scope/cohort/input hashes và approvals phù hợp. Nếu frozen consensus workflow chưa thuộc task này, có thể giới hạn API hiện tại thành **synthetic-only** với output scope tường minh và từ chối production evaluation cho đến khi có verified loader. Không gọi những dict chỉ tự khai complete là consensus đã xác minh.
- Kiểm tra mỗi ranking là permutation đúng một lần của cohort IDs, đúng số row/rank, và khớp frozen selector/input commitment trước khi tính metric. Reject duplicate, missing, out-of-cohort hoặc thay đổi ranking trái freeze.
- Thêm regression controls cho unapproved partial dicts và duplicate ranking; không để metrics có recall >1 hoặc counting một run nhiều lần.

Không yêu cầu sinh consensus held-out hoặc bổ sung gold để sửa nhóm này.

## R25.2 — `unknown` đang bị gọi là verified discrepancy

`derive_binary_targets()` và definition trong prereg dùng `official_score_raw == 1` và `task_outcome != verified_success` cho `target_verified_outcome_discrepancy`. Vì thế raw-positive + audited `unknown` cho strict target **true**.

Unknown là kết quả chưa được xác minh, không chứng minh official positive sai. Việc thiếu bằng chứng vẫn có thể là một `target_audit_informative_finding`; hai estimand phải tách rõ.

Yêu cầu: strict verified discrepancy chỉ true khi known outcomes đối nghịch (score 1 + verified negative; score 0 + verified success). Giữ unknown là unresolved/abstain ở chiều strict, công bố denominator/uncertainty tương ứng; broad informative target có thể giữ như thiết kế hiện tại. Nếu chủ ý đo unsupported official positives, dùng tên/định nghĩa riêng, không trình bày nó là lỗi outcome đã xác minh. Sửa code + spec/JSON/Markdown nhất quán và thêm controls cho unknown, known agreement và hai chiều known contradiction.

## R25.3 — Timing accounting nhận overlap cùng reviewer và boot identity thiếu

Hai synthetic stopwatch sessions của **cùng reviewer**, khác run, cùng boot, intervals `[1,101]` và `[51,151]` giây đều qua validator. Cost summary cộng **200 giây** mà không báo overlap, trong khi union của thời gian reviewer là **150 giây**. Cùng reviewer không được ngầm tính hai lần một khoảng wall time trong cost curve của audit tuần tự.

Ngoài ra, `boot_id_start = boot_id_stop = null` vẫn qua stop/verify và được nhận vào measured cost. Equality giữa hai unknown không chứng minh same-boot monotonic interval, trái với mức đảm bảo mô tả trong codebook.

Yêu cầu sửa:

- Với cost của reviewer tuần tự, reject cùng-reviewer overlapping sessions trên cùng clock domain, hoặc đánh dấu/exclude/union theo một accounting policy đã định nghĩa. Các reviewer khác nhau có thể overlap; không dùng timestamps monotonic của các boot/host khác nhau như cùng clock domain.
- Thiếu boot identity phải reject khỏi empirical same-boot cost hoặc giữ timing unverified rõ ràng, không xem `null == null` là đã kiểm chứng.
- Regression tests cho overlap/non-overlap, khác reviewer và missing boot; chỉ dùng synthetic timing inputs trong test.
- Mô tả giới hạn của self-hashes chính xác: checksum phát hiện thay đổi không kèm re-seal, không chứng minh tác giả đã start CLI trước khi đọc, và không ngăn một người có quyền ghi tự tạo post-hoc timestamps rồi tính lại hashes. Không cần triển khai remote attestation trong task này; chỉ giới hạn claim và yêu cầu workflow trung thực/commitment phù hợp.

## Làm rõ thiết kế lấy mẫu trước khi freeze lại

- Quota react negatives `3/9` và `2/11` là allocation có chủ ý thiên về static gaps, **không phải proportional allocation** của 5 mẫu theo `9/20` và `11/20` (kỳ vọng proportional là 2,25 và 2,75). Sửa câu mô tả; có thể giữ nguyên thành viên.
- `n_h/N_h` là sampling fraction chính xác. Nếu gọi là inclusion probability thiết kế để dùng HT/IPW, cần công bố cơ chế randomization/giả định hash-as-random. Một selection cố định hoàn toàn theo seed + IDs không tự tạo ra bảo đảm design-unbiased. Finite-cohort evaluation trên 16 run vẫn có thể làm mà không suy rộng ra pool 31.
- Trước annotation, tái xuất/commit lại các artifact candidate bị ảnh hưởng và ghi revision. Giữ evidence review của bản đầu, Protocol v0.1, originals và discovery consensus nguyên vẹn. Chưa điền nhãn held-out trong lượt sửa này.
