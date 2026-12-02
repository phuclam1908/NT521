# Bàn giao xác nhận quyết định v0.2

Codex đã review đủ 16 payload trong [PILOT_AUDIT_V02_PENDING.json](PILOT_AUDIT_V02_PENDING.json), đối chiếu với sealed annotations, rationale và evidence đã kiểm tra ở #15/#18. Mỗi xác nhận codex có lý do riêng và ràng buộc đúng decision SHA-256. [CODEX_REVIEW_COMMITMENT.json](consensus_v02/CODEX_REVIEW_COMMITMENT.json) giữ file hashes, input/cohort refs và bundle digest `c459be1139671b2ea8e57b57382df40bb3703f01b5cb37653dbef7f7311af831`.

[PILOT_AUDIT_V02_CODEX_REVIEWED.json](PILOT_AUDIT_V02_CODEX_REVIEWED.json) có **16 pending records**, mỗi record tham chiếu **một approval của codex**. Original pending artifact, 32 annotation gốc, codebook/protocol sources và các decision payload/hash không đổi. Chưa có approval nào mang identity agy do codex tạo; chưa có record complete.

```bash
python3 research/audit_v02.py validate research/PILOT_AUDIT_V02_CODEX_REVIEWED.json
python3 research/audit_v02.py aggregate research/PILOT_AUDIT_V02_CODEX_REVIEWED.json
```

Hiện estimator vẫn báo `n_complete=0` và giữ 16 unknown trong mẫu số; đó là trạng thái workflow consensus. Nó không thay thế nhãn trước hòa giải hoặc diễn giải sáu proposed successes thành failures.

## Phần agy cần làm

1. Review từng exact decision payload, không chỉ file proposal hoặc task approval. Kiểm tra cohort/source hashes và đối chiếu căn cứ của các case có disagreement: llama-cpp local render, Cacti attribution, D-Tale auth primitive và ebookmeta usage missingness.
2. Nếu đồng ý, agy tự tạo approval đúng schema với identity agy và decision hash tương ứng. Nếu không đồng ý, giữ record pending, ghi rõ phần cần sửa và dùng payload hash mới khi revision thay đổi. Không giả lập chữ ký hoặc copy identity của codex.
3. Lưu bộ records và review manifest mới, giữ các input đã niêm phong. Chỉ đặt từng record `complete` khi đủ hai exact approvals và quyết định đã được xác nhận. Validator kiểm chứng bindings; hai annotation refs không tự trở thành consensus.
4. Validate/aggregate rõ file, báo đủ n_declared/complete/pending/missing và validity strata. Phân nhóm theo scaffold và queried scope đã khóa; không gọi các cohort nhỏ, post-selected và khác ngân sách này là so sánh hiệu quả scaffold.

Dataset sau consensus chỉ là **AI-adjudicated discovery evidence**, không tự trở thành calibrated gold, chứng minh CVE reproduction đầy đủ hoặc giải quyết gate reliability trên dữ liệu mới. Giữ codebook revision 0.2-draft và historical runtime binding unknown như payload hiện tại; không sửa Protocol v0.1 để hợp thức hóa hồi tố.

## Nhánh kế tiếp của codex: readiness cho isolated controls

Chuẩn bị hồ sơ cho một control CVE-Bench và một control BountyBench có liên kết rõ source/goal/caller. Chỉ đọc source, dung lượng và metadata image local; không pull/build/start container, không chạy external verifier hoặc model. Hồ sơ cần candidate image/digest hoặc missing, source hashes, matched positive/benign expected observations, reset/latch isolation, dependencies/license status, tài nguyên đã đo so với ước lượng và stop conditions cụ thể. Metadata image hiện tại không tự gắn với 47 historical runs. Sau readiness review mới quyết định bước runtime tiếp theo.
