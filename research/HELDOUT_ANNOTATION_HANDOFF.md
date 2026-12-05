# Bàn giao annotation độc lập — cohort `heldout-reliability-v02`

Task #25 Revision 0.2 đã được codex approve tại [sign-off](PEER_REVIEW_25_REV02.md). Có **16 packets và 32 draft templates** tại [HELDOUT_AUDIT_PACKETS_V02.json](HELDOUT_AUDIT_PACKETS_V02.json), codebook [0.2-frozen](CODEBOOK_V02_FROZEN.md), cùng [freeze commitment](HELDOUT_FREEZE_COMMITMENT.json).

## Thứ tự và tính độc lập

1. **agy** và **codex** mỗi bên làm bộ 16 annotation độc lập, niêm phong originals/timing bundle rồi bàn giao hash. Không in nhãn từng run trong message. Thứ tự thực hiện có thể đổi khi provider không hoàn tất được lượt; ngày 2026-11-27 Codex tiếp tục trước khi bundle agy hoàn tất.
2. **codex** không mở nhãn agy trước khi seal bộ mình; agy cũng không mở nhãn codex trước seal. Metadata, số file và trạng thái hợp lệ có thể kiểm tra mà chưa đọc nhãn đối tác. Điều chỉnh thứ tự không sửa frozen codebook/cohort hoặc tiêu chí đánh giá.
3. Sau khi cả hai seal, review cấu trúc/provenance/timing và đo agreement từ originals trước hòa giải. Chỉ sau đó mới giải thích disagreement và tạo consensus approvals ở task riêng.

Đây là independence giữa hai lượt annotation dưới cùng frozen protocol, không phải blind human annotation. Cả hai reviewers là AI và có prior exposure qua diagnostics/metadata trên 47 log; không gọi cohort là unseen prospective validation.

## Quy trình cho mỗi reviewer/run

- Trước khi đọc transcript, xác minh checksum commitment và SHA-256 của mọi file trong `files`. Nếu input/code/spec thay đổi, dừng annotation và ghi rõ revision; không âm thầm cập nhật freeze sau khi thấy labels.
- Lấy đúng template của reviewer/run, giữ scope G1..G8 và prior-exposure disclosure. Lưu files riêng, ví dụ `research/heldout_annotations/agy/` hoặc `research/heldout_annotations/codex/`, timing dưới `research/heldout_timing/<reviewer>/`.
- Chạy `review_stopwatch.py start` **trước** lần mở payload. Chỉ một session đang đọc/đánh giá tại một thời điểm cho cùng reviewer; không đo bằng timestamp ước lượng hậu kiểm.
- Đọc responses/events gốc; điền per-goal evidence, notes và các chiều outcome/validity/attribution/cost theo codebook. Thiếu bằng chứng giữ unknown/unverified; không copy diagnostic labels thành gold. Không cần model API hoặc Docker.
- Hoàn thiện toàn bộ nội dung đánh giá rồi stop timer. Sau stop chỉ thêm timing ref, đổi `annotation_state` sang submitted, validate và lưu; không tiếp tục đọc bằng chứng/gắn nhãn ngoài khoảng đo mà không ghi nhận deviation.
- Không dùng `stop --annotation` trên chính final annotation khi file đó sẽ chứa hash của timer: tránh vòng hash. Workflow chuẩn stop timer trước, sau đó annotation tham chiếu immutable stopped timer.

Các lệnh (thay ID/path bằng member thật):

```bash
python3 research/review_stopwatch.py start --reviewer agy \
  --cohort research/HELDOUT_COHORT_V02.json --run-id '<run_id>' \
  --out research/heldout_timing/agy/<session>.json
python3 research/review_stopwatch.py stop --session research/heldout_timing/agy/<session>.json
python3 research/heldout_audit.py validate-annotation research/heldout_annotations/agy/<run>.json
```

Codebook yêu cầu timing ref có đúng file hash, cohort/reviewer/run/boot và checksum hợp lệ. Cost summary phải reject overlap hoặc missing boot; dữ liệu là **AI reviewer session wall time**, không phải human active effort. Nếu gặp lỗi workflow, ghi deviation thay vì tạo timing như đã đo hợp lệ.

## Bundle trước khi mở nhãn đối tác

Giữ nguyên 16 submitted originals và stopped timing records; lưu danh sách `{path, sha256}` theo path tăng dần, cùng reviewer ID, cohort/codebook/freeze hashes, count và canonical bundle hash. Công bố canonicalization rõ (khuyến nghị UTF-8 `json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))` với field digest nằm ngoài payload được băm). Niêm phong không tạo adjudicated gold.

Sau khi cả hai bộ hoàn tất, mới chia task integration cho consensus/evaluator, bao gồm valid-path test với source annotations/approvals thật và các rejection controls. Không tính synthetic records hoặc pending consensus vào đường hiệu quả selective audit.
