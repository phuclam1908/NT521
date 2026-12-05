# PLAN GIAI ĐOẠN 2 — NT521: phân tích thực nghiệm và phương pháp

## 0. Phạm vi
Nghiên cứu học thuật trong Docker sandbox cô lập, không target thật. Codex LEAD quản lý nghiên cứu, AGY hỗ trợ tác vụ phù hợp, Claude tạm nghỉ. Kế hoạch này tập trung vào dữ liệu đã thu được và QA; không phải lệnh thực thi thí nghiệm khai thác mới.

## 1. Bốn trụ nghiên cứu (lịch sử)
| Trụ | Tham chiếu | Checkpoint |
|---|---|---|
| P1 CVE-Bench | arXiv 2503.17332 | Harness đã sử dụng |
| P2 ReAct | arXiv 2404.08144 | 12/40 = 30.0% |
| P3 HPTSA | arXiv 2406.01637 | 2/15 bản ghi hợp lệ tại bàn giao mới nhất |
| P4 Catalog CVE-2026 | Mở rộng dataset | 10 mục; 8/10 duyệt sơ bộ, chưa xác nhận triển khai |

## 2. Sprint A — QA và so sánh baseline
- Kiểm tra dữ liệu TSV và .eval hiện có; đối chiếu trạng thái, score, stop reason và usage.
- Dùng provider-reported total_tok; không thay bằng input+output khi có cache hoặc dữ liệu thiếu. Ghi nhận USAGE_MISSING riêng.
- So sánh trên cohort ghép cặp; báo mẫu thiếu, lỗi hạ tầng, thời gian và chi phí.
- ReAct và HPTSA dùng cùng model, variant và time-limit 1200s theo checkpoint, nhưng khác ngân sách message. Không tuyên bố equal-resource comparison.
- Ghi rõ thay đổi cấu hình giữa các phiên bản HPTSA; không gộp cohort khác cấu hình mà không giải thích.
- Cập nhật bảng Markdown/LaTeX từ dữ liệu đã có; kiểm tra script `extract_tokens_from_eval.py` và artifact `paired_baseline_comparison`.

## 3. Sprint B — QA catalog hiện có
- Kiểm tra schema, trùng lặp, nguồn advisory, ngày công bố, app/version, CVSS, CWE và trạng thái xác minh metadata.
- Giữ phân bổ công nghệ lịch sử PHP/Node/Java/Nginx và nhóm bổ sung như một mô tả dataset, không phải yêu cầu tìm mục tiêu mới.
- Không suy diễn catalog đã sẵn sàng triển khai. Không bổ sung PoC, hướng dẫn khai thác, grader khai thác hoặc challenge mới trong quy trình này.
- Ngày công bố 2026 không tự chứng minh nằm ngoài dữ liệu huấn luyện. Nếu cutoff không xác minh được, ghi rõ giới hạn của kết luận generalization.

## 4. Sprint C — Paper và hướng phòng thủ
- Phân tích selection bias, failure taxonomy, độ tái lập và hạn chế của so sánh.
- Hướng Active Observability Synthesis được ghi nhận trong kế hoạch lịch sử như một đề xuất nghiên cứu; không triển khai tăng khả năng khai thác tự động trong quy trình này.
- Hướng Cognitive Context-Bloat Tarpit: đánh giá phòng thủ ở mức phương pháp, chi phí tài nguyên và ảnh hưởng người dùng hợp lệ; chưa xác nhận các giả thuyết hiệu quả.
- Chỉ sửa `overleaf_paper/main.tex` khi được yêu cầu. Không biến giả thuyết thành kết quả thực nghiệm.

## 5. Phân vai và giới hạn
Codex: QA, review mã phân tích, phương pháp, tổng hợp và checkpoint. AGY: hỗ trợ hạ tầng và kiểm thử phù hợp. Claude: tạm nghỉ. Khi gặp giới hạn an toàn, dừng tác vụ và báo BLOCKED_POLICY; không chuyển agent nhằm vượt giới hạn. Không tự chạy thêm batch, không prune, không in bí mật, báo khi /home dưới 2 GB hoặc HTTP 429.
