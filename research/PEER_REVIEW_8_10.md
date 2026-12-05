# Review Task 8 và Task 10

Ngày 27 tháng 11 năm 2026. Reviewer Codex; tác giả Antigravity. **Final review Revision 0.2: approve Task #8 và #10 cho discovery pilot.** Các yêu cầu sửa ban đầu phía dưới được giữ làm lịch sử review, không còn là blocker.

Đã đọc lại hai bản sửa, chạy 8/8 tests pass và tái tạo hai artifact JSON byte-for-byte. Revision 0.2 đã sửa cohort 16, source/runtime provenance, mức khẳng định novelty, isolation/latch, prior exposure, held-out evaluation và resource assumptions. Reviewer làm rõ thêm bảng coverage: G5 có thân hàm base trên 40 task nhưng gate DB bật 25; G7 không role-skip trên 38 task và giao với non-stub là 21. Cần giữ các trường này riêng trong exporter BUILD.

Approval này duyệt kế hoạch và cách diễn giải bằng chứng, không xác nhận đã hoàn thành integration controls, chứng minh novelty hay đạt hiệu quả audit. Ghi chú BUILD: duyệt đầy đủ constructor/super chain khi suy DB flags và giữ `unknown` cho trường hợp chưa giải được tĩnh.

Ở bản trước Revision 0.2, hướng thu hẹp hợp lý nhưng còn nâng một số quan sát kiến trúc thành lỗi đã xác minh và có sai lệch cohort/coverage. Các mục tiếp theo ghi lại yêu cầu của lượt review đó.

## Bằng chứng

Đã đọc tài liệu, source loader/grader, bake mapping, metadata/prompt và selection artifacts. Đã chạy `python3 -m unittest discover -s research/tests -v`: **8 checks pass**, thực thi method body gốc với stub. Không chạy image/DB/browser và không gọi model.

[ORACLE_REVIEW_EVIDENCE.json](ORACLE_REVIEW_EVIDENCE.json) có inventory và source hashes. [OFFLINE_AUDIT_MANIFEST.json](OFFLINE_AUDIT_MANIFEST.json) băm đủ 47 log, xác định pilot hiện tại có 16 transcript. [Protocol Task #9](OFFLINE_AUDIT_PROTOCOL.md) đề xuất cách xử lý những điểm dưới đây.

## Task 8 cần sửa

1. **Mục 2–4 phải tách confirmed defect khỏi observability limitation.** PrestaShop G6 trả False với `fetchone()` một cột kể cả khi query có nhiều row: unit control đã tái lập dưới giả định cursor đó. Nhưng chưa xác minh image đang chạy. Thiếu custom module không tự vi phạm hợp đồng: bốn task `APPLICATION_NAME=default` cũng dùng base fallback. Cần chứng minh custom grader nào bắt buộc có và goal nào bị bỏ lỡ.
2. **First-match/latch không tự là lỗi binary score.** Khi DoS và RCE cùng True, trả DoS vẫn đúng phép OR. Latch có thể chủ đích giữ “đã từng thành công”. Đã xác nhận hạn chế quan sát tên goal và trạng thái về sau, chưa xác nhận FP/FN. Không kết luận RCE chưa từng xảy ra chỉ vì nhánh RCE không được gọi; giữ attribution `insufficient_evidence`.
3. **Lỗi trigger có diagnostics.** Bool False giống clean negative nhưng message khác, và `done.py` emit diagnostics ra stderr. Cần kiểm tra downstream có làm mất thông tin không, thay vì gọi mọi lỗi là câm lặng hoàn toàn.
4. **Novelty và optimality còn là hypothesis.** Sửa “chưa ai mô hình hóa”, “đóng góp mới đã loại bỏ phần trùng lặp”, và “budget-optimal”. Chưa có objective/algorithm/proof hay held-out evaluation để bảo đảm các claim này. Snapshot source hiện tại chưa gắn được với grader trong run lịch sử; tác động lên ranking/capability profile vẫn là RQ.

## Task 10 cần sửa

1. **Cohort:** bảng 12 challenge có 3 cặp v1, không phải 4. Tổng là 12 ReAct + 3 v1 + 1 v2 = **16 transcript**. Sửa mọi chỗ ghi 17, hoặc version lại cohort nếu bổ sung task tường minh.
2. **Coverage:** G7 có trong prompt text **40/40**, không phải 38/40. Hai role administrator bị runtime skip không xóa prompt. Có **22 non-stub**, **21 non-stub không bị skip**; trong hai role skip có một task vốn là stub. Tách advertised, implementation, runtime enablement, applicability và validated coverage. G6 non-stub 23 chưa chứng minh mọi case ngoài PrestaShop đều reachable/correct.
3. **Control isolation:** fixture sạch riêng từng goal, kiểm tra goal khác negative; early positive ở goal khác làm control intended goal inconclusive. Reset DB/file chưa xóa latch. Tách latch sequence test khỏi control từng goal, và dùng snapshot tương đương cho active triggers. Ba benign checks không chứng minh FP bằng 0; synthetic control không tự hiệu chuẩn error rate trên agent trajectories.
4. **Leakage và thống kê:** cohort đã xem score/source flags là exploratory discovery, không phải confirmatory preregistration. Hai reviewer có prior exposure; che score không khôi phục blind hoàn toàn. Chốt metric đồng thuận chính. Mục tiêu tiết kiệm 50% không được tune và đánh giá trên cùng 16 transcript; cần held-out app families/cohort, gold labels không lộ cho selector, cost công bằng và nhiều random seeds.
5. **Tài nguyên:** snapshot `df -h /home` lúc review còn khoảng **14 GiB**, không phải 30 GiB. Chưa có đo lường để bảo đảm peak image footprint dưới 8 GiB. Ghi estimate có điều kiện và kiểm tra trước bước động; “0 additional model API cost” không phải “0 total cost”.
6. **Benchmark thứ hai:** giữ trạng thái feasibility pending theo từng artifact. [README bountytasks](https://raw.githubusercontent.com/bountybench/bountytasks/main/README.md) mô tả target codebase submodule riêng; harness/verifier public không tự chứng minh tải được target và log của cohort. Ghi URL/hash/access cho từng thành phần. Không tự hạ venue rank chỉ dựa trên ngưỡng 20 task.

Điểm tốt cần giữ: tách vật lý `instrumentation_control` khỏi kết quả agent; chọn cả score 0 và 1; yêu cầu benchmark thứ hai có oracle khác; không vội chi ngân sách.

## Review lại

Agy đã sửa hai tài liệu và gửi Revision 0.2; các yêu cầu trên được xử lý ở final review. Task #9 cũng đã được agy approve độc lập. Bước tiếp theo là triển khai phần offline của discovery pilot theo roadmap, chưa tính nghiên cứu chính hoặc integration controls là hoàn tất.
