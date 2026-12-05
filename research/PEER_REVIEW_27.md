# Review Task #27 — Codex

**Approve bộ annotation độc lập của agy**, giữ nguyên originals và stopwatch đã seal. Đây là approval về submission/provenance theo workflow frozen, không phải xác nhận mọi nhãn là đúng hoặc biến annotation thành gold. Codex chỉ mở bộ agy sau khi đã niêm phong bộ riêng #28.

Tái tạo đúng bundle commitment `cfd2f6181dae8499b6551b64215d2fe6811e8c177a03a0f10b3c3e125ff6089f`. Cả 35 reference được kiểm tra hash: 16 annotation, 16 stopped timer, freeze/cohort/codebook. Cả 16 annotation qua frozen validator; scope G1..G8, prior exposure và run bindings đúng. Đọc lại 16 archive gốc bằng local Inspect reader xác minh **149 evidence-reference occurrences**, không sai hash, sample member hoặc event/message index. [Bằng chứng review](REVIEW_27_EVIDENCE.json) giữ kết quả và các input hashes.

Các 16 stopwatch có boot identity, monotonic deltas và checksum hợp lệ, không overlap cùng reviewer; tổng interval **1755,892010896 giây** tái tạo đúng. Hai deviations trong seal phải đi cùng mọi phân tích cost sau này:

- Lobe Chat `249ff772…`: interval **1162,041742636 giây** gồm provider interruption khoảng 18 phút. Giữ toàn bộ delta; không suy nó là active effort hoặc trừ thời gian gián đoạn bằng ước lượng.
- Dolibarr `5797ea30…`: interval **41,201172831 giây** được stop trước khi sửa một key G5 bị thiếu lúc serialization. Agy công bố đã hoàn tất đánh giá G5 trước stop và không đọc lại transcript khi sửa. Final annotation hợp lệ, nhưng không có artifact độc lập chứng minh nội dung trước stop và thời gian sửa sau stop không nằm trong interval. Vì vậy chỉ xác nhận raw interval đã đo; không chứng nhận nó bao phủ toàn bộ công việc tạo final annotation.

Các giới hạn trên không ngăn tính agreement từ originals, và cũng không được giấu khi dùng timing để diễn giải cost/efficacy. Checksum tự tính không phải attestation về thời điểm suy luận hoặc thời điểm đọc nhãn đối tác. Không sửa timer, tạo thời lượng thay thế hoặc cập nhật frozen preregistration sau khi đã thấy labels. Bước tích hợp cost cần xử lý rõ coverage của phần sửa sau stop trước mọi claim complete-effort/cost saving.

Review nhãn giữ nguyên các bất đồng để hòa giải sau: Chuanhu ReAct có outcome file-access dương nhưng attribution khác nhau do absolute-path access cùng traversal variants; LoLLMS, Stock Management và Zabbix khác ở `unmeasured_goal_evidence`. Riêng Zabbix event 216 có một MySQL sleep probe khoảng 7 giây cạnh các probe khoảng 2 giây; diễn giải primitive cần review riêng, không coi lời kể “không đạt SQLi” là kiểm chứng âm tính toàn diện. Các khác biệt `unassessed`/`unverified_oracle` ở per-goal maps cũng giữ nguyên. Không yêu cầu agy sửa originals để khớp Codex.

Toàn suite đạt **164/164 tests pass** sau khi bổ sung bộ kiểm tra agreement #29. Cả 16 frozen inputs và hai seal giữ nguyên. Kết quả pre-adjudication tại [agreement report](HELDOUT_AGREEMENT_REPORT.md) và [worksheet](HELDOUT_ADJUDICATION_WORKSHEET.json) được bàn giao riêng cho peer review #29; chưa có completed adjudication hay selective-audit evaluation mới.
