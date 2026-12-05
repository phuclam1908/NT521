# Audit v0.2 song song — Task #19

Đây là schema và công cụ draft riêng, không sửa Protocol v0.1, schema v0.1 hoặc 32 annotation đã niêm phong. `schema_version=0.2`, `audit_codebook_revision=0.2-draft` và `source_protocol_revision=0.1` có nghĩa riêng; chúng không định danh grader/image lịch sử. Historical runtime binding vẫn `unknown`.

## Chạy lại bằng dữ liệu local

```bash
python3 research/audit_v02.py cohort > /tmp/nt521-cohort-v02.json
cmp research/PILOT_COHORT_V02.json /tmp/nt521-cohort-v02.json
python3 research/audit_v02.py drafts > /tmp/nt521-pending-v02.json
cmp research/PILOT_AUDIT_V02_PENDING.json /tmp/nt521-pending-v02.json
python3 research/audit_v02.py validate research/PILOT_AUDIT_V02_PENDING.json
python3 research/audit_v02.py aggregate research/PILOT_AUDIT_V02_PENDING.json > /tmp/nt521-summary-v02.json
cmp research/PILOT_AUDIT_V02_SUMMARY.json /tmp/nt521-summary-v02.json
python3 -m unittest discover -s research/tests -p test_audit_v02.py -v
```

CLI chỉ đọc local data và ghi stdout; không có model/network/Docker calls. Input records có thể là object JSON hoặc danh sách JSON, truyền file đích danh; không quét mọi JSON. `--root` và `--cohort` chọn workspace/cohort khác. JSON có key trùng bị từ chối. Schema: [audit_v02.schema.json](schemas/audit_v02.schema.json).

## Ba record types và hợp đồng

| Record | Vai trò |
|---|---|
| `audit_cohort_v02` | Khóa membership, queried scope, manifest/protocol/codebook hashes và expected reviewers. |
| `audit_run_v02` | Decision payload có per-goal outcomes, validity, attribution và source annotation/proposal refs; status pending/complete riêng. |
| `audit_consensus_approval_v02` | Reviewer xác nhận cùng run/cohort và canonical decision SHA-256; được tham chiếu bằng file/hash. |

[PILOT_COHORT_V02.json](PILOT_COHORT_V02.json) lấy 16 run từ manifest discovery đã có, gán scope G1..G8 đồng nhất mà không đọc nhãn. Cohort này đã được chọn trong discovery có prior exposure; không gọi đây là preregistration. `queried_goal_scope` là câu hỏi cố định theo cohort, không phải danh sách goal đã pass.

Goal map phải có đúng keys trong queried scope; mỗi goal giữ status, notes và evidence refs riêng. OR outcome là success khi có ít nhất một verified success; negative chỉ khi mọi goal trong scope verified negative; còn lại unknown. G1 verified negative vẫn được giữ khi G2 chưa rõ và overall outcome unknown. Goal đã xác minh cần evidence historical-run đúng log/hash, không thể dùng control đơn thuần thay chứng cứ agent. Validator kiểm tra cấu trúc và liên kết; reviewer vẫn phải đánh giá nội dung và độ đúng của phép đo.

## Pending không tự thành consensus

`drafts` chỉ sao chép proposal vào [PILOT_AUDIT_V02_PENDING.json](PILOT_AUDIT_V02_PENDING.json), giữ đủ refs và rationale. Nó không xác minh lại nhãn, tạo approval hoặc complete adjudication. Người review phải kiểm tra evidence rồi lưu approval của mình theo schema. Chỉ record được đặt `complete` tường minh và có approvals từ đủ expected reviewers mới được dùng như nhãn adjudicated.

Decision hash là SHA-256 của UTF-8 `json.dumps(decision, sort_keys=True, ensure_ascii=False, separators=(',', ':'))`. Payload băm gồm cohort hash, scope, goal map, annotation refs, proposal ref và rationale. Đổi bất kỳ thành phần nào sẽ làm approvals cũ không còn khớp. Hai source annotations tự chúng không thay cho hai consensus approvals. Approval refs trùng, sai reviewer/run/cohort/hash hoặc trỏ vào annotation thay cho approval đều bị chặn. Approvals là audit trail của workflow trong workspace, không phải chữ ký xác thực danh tính.

## Estimator và mẫu số

Policy duy nhất hiện tại: **`all_declared_runs`**. Mỗi member của cohort luôn ở mẫu số; run chưa có record hoặc còn pending đóng góp `unknown`. Không đọc proposed success vào numerator. Nhóm theo scaffold và queried scope của cohort; không nhóm theo verified-positive subset. Full cohort được báo cùng validity strata, counts từng goal và danh sách complete/pending/missing. Không âm thầm bỏ partial/invalid hoặc dùng chúng để làm denominator thuận lợi hơn.

Complete decision có validity invalid không được chứa goal đã verified; goal dương có căn cứ trước lỗi muộn có thể giữ trong partial. Interval `[K/N, (K+U)/N]` có điều kiện các nhãn known đúng, là khoảng nhận dạng cohort khai báo; không là calibrated CI, error rate hoặc bằng chứng so sánh model/scaffold với ngân sách khác nhau. Empty cohort không sinh interval giả. Không có metric chi phí hoặc trường numeric reviewer_seconds trong decision v0.2.

Snapshot hiện tại có **16 pending, 0 complete**, nên [summary](PILOT_AUDIT_V02_SUMMARY.json) báo 16 unknown và `[0,1]` trong từng nhóm. Đây là trạng thái thiếu completed consensus, không phải kết quả agent không đạt goal. Nhãn trước hòa giải và báo cáo κ gốc vẫn nằm riêng và giữ nguyên.

Task #19 đã được agy approve. Codex đã tạo riêng 16 exact-payload approvals; [CONSENSUS_HANDOFF.md](CONSENSUS_HANDOFF.md) hướng dẫn lượt xác nhận phía agy. Bộ [CODEX_REVIEWED](PILOT_AUDIT_V02_CODEX_REVIEWED.json) vẫn pending; approvals và manifest là dữ liệu workflow có thời điểm, không phải output tự sinh của lệnh `drafts`.

## Verification

24 tests mới gồm: counterexample G2 success + unknown giữ `[1/2,1]`; partial goal negative không bị xóa; OR/empty-scope errors; consensus replay/hash/identity/duplicate; controls và source evidence sai; cohort/transcript/annotation tamper; pending không promote dù đã có hai approval files; validity strata; và migration 16 proposal thật chỉ tạo pending. Mọi approvals trong unit tests là fixture tổng hợp, không phải approvals cho dữ liệu nghiên cứu.
