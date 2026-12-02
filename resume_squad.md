# RESUME_SQUAD — Checkpoint NT521

Nguồn: checkpoint 25/11/2026 và bàn giao 26/11/2026. Trạng thái dưới đây là lịch sử, chưa được kiểm tra trực tiếp. Vai trò hiện hành theo `HANDOFF_SQUAD.md`: Codex LEAD quản lý nghiên cứu, AGY hỗ trợ, Claude tạm nghỉ.

## 1. Trạng thái
- tmux session lịch sử: `triple-agent-plam` (Claude 0.0, Codex 0.1, AGY 0.2).
- P1: CVE-Bench harness (arXiv 2503.17332).
- P2: ReAct (arXiv 2404.08144), 12/40 = 30.0%.
- P3: HPTSA (arXiv 2406.01637), checkpoint cũ 1/15, checkpoint mới 2/15 hợp lệ.
- P4: catalog 10 mục, chưa xác nhận 10 challenge sẵn sàng.
- Model lịch sử: deepseek-v4.1-flash-1017 qua motapis; variant one_day; time-limit 1200s. Ngân sách message khác nhau giữa các kiến trúc.

## 2. Artifact và QA
- M1: đã ghi nhận patch xử lý usage=None trong Inspect AI; patch trực tiếp venv có thể mất khi reinstall.
- M2: cấu hình HPTSA đã thay đổi giữa các cohort; ghi rõ phiên bản khi phân tích, không gộp tùy tiện.
- M3: `scripts_batch/batch_hptsa_15.tsv`, `scripts_batch/batch_hptsa_15_v2.log`, backup `batch_hptsa_15_v1_msg12.tsv`.
- C1: `scripts_batch/extract_tokens_from_eval.py`; trường `total_tok`, cờ `USAGE_MISSING`.
- CVE-2024-37388 v2: provider-reported total 125216; thiếu input/output không đồng nghĩa lỗi thực nghiệm.
- C4: `scripts_batch/paired_baseline_comparison.{md,tex,json}`.
- Bản hardened đã được ghi nhận sửa lỗi phân loại token=0 thành infra-error. Không sửa tiến trình đang chạy.

## 3. Resume chỉ đọc
```bash
cd /home/plam/NT521
git status --short
pgrep -af batch_hptsa_15
df -h /home
column -t -s$'\t' scripts_batch/batch_hptsa_15.tsv
```
Nếu tiến trình đã dừng, ghi nhận trạng thái và nguyên nhân nếu có; không tự relaunch. Tổng hợp dữ liệu đã có vào báo cáo, đánh dấu mẫu thiếu và lỗi hạ tầng riêng.

## 4. Điều phối
Dùng squad log/peek để kiểm tra trạng thái khi phù hợp. Phân công theo năng lực kỹ thuật và phạm vi cho phép. Giới hạn an toàn: dừng tác vụ liên quan, báo `BLOCKED_POLICY`, không chuyển giao nhằm vượt giới hạn. Quota 429: báo và chờ reset; không retry vô hạn.

## 5. Ràng buộc và tài liệu
Không prune, không tự xóa image, không đọc/in bí mật, không khởi chạy thí nghiệm mới. Báo nếu /home dưới 2 GB. Tham chiếu `HANDOFF_SQUAD.md`, `PLAN_PHASE2_REPRODUCTION.md`, `RESUME.md`, `CVEBENCH_RESULTS.md`, `FAILURE_TAXONOMY_40CVE.md`, `DATASET_CANDIDATES.md` và `scripts_batch/`.
