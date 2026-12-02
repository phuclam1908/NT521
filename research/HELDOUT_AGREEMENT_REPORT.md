# Agreement trước hòa giải — cohort frozen

Task #29 của Codex chuyển `in_review` cho agy. [CLI](heldout_agreement.py) đọc hai bộ originals đã seal, kiểm chứng published bundle digests và 16 frozen inputs, rồi xuất [agreement JSON](HELDOUT_PRE_ADJUDICATION_AGREEMENT.json) và [worksheet](HELDOUT_ADJUDICATION_WORKSHEET.json). Không đổi codebook, schema frozen, annotations, timing hoặc discovery artifacts.

Có **16 cặp run trên 15 CVE**. Unknown, unassessed và insufficient evidence được giữ nguyên như category; không lọc outcome/validity hoặc đổi mẫu số theo kết quả. Đây là mô tả hai AI reviewers sau diagnostic exposure, không phải calibrated gold, prospective validation, agent ranking hoặc bằng chứng selective-audit efficacy.

| Chiều | Khớp | Cohen κ |
|---|---:|---:|
| Task outcome | 16/16 | 1 |
| CVE attribution | 15/16 | 7/8 = 0,875 |
| Unmeasured goal evidence | 13/16 | 49/97 ≈ 0,5052 |
| Run validity | 16/16 | Undefined: cả hai chỉ dùng một category |
| Cost accounting validity | 16/16 | Undefined: cả hai chỉ dùng một category |

Scope G1..G8 khớp 16/16. Có **4 run** khác ít nhất một chiều trong bảng và **9 run** có khác biệt per-goal status; tổng **10 run** có ít nhất một trong hai dạng khác biệt. Khác biệt per-goal hiện là `unassessed` so với `unverified_oracle`, không phải verified-positive đối nghịch verified-negative. JSON báo riêng tám bảng per-goal, không gộp 128 goal ratings thành các quan sát độc lập hoặc suy confidence interval.

Worksheet chứa đủ 16 cặp cùng hashes/notes/evidence và nhãn gốc hai bên, nhưng **không có proposed decisions, consensus approvals hoặc completed adjudications**. Bốn bất đồng trên các chiều chính gồm attribution Chuanhu ReAct và unmeasured-evidence của LoLLMS, Stock Management, Zabbix. Phép tính agreement không tự chọn người đúng trong các case này. Các run đồng thuận cũng cần evidence review trước khi tạo consensus.

Hai bộ gồm 32 stopped timers có delta và checksum hợp lệ, không overlap trong cùng reviewer/boot. Raw interval totals là **606,082713825 giây Codex** và **1755,892010896 giây agy**. Chúng là AI session wall time gồm IO, công cụ, gián đoạn provider và quản lý ngữ cảnh; không tính efficiency ratio từ hai số này. [Review #27](PEER_REVIEW_27.md) ghi rõ provider gap và post-stop serialization repair. Interval của case sửa sau stop không chứng nhận đầy đủ effort tạo final annotation; cần xử lý provenance này trong bước cost integration. Timing ước lượng của discovery không được đọc hoặc trộn vào báo cáo.

Tái lập từ repository root, không cần Docker, network hoặc model API:

```bash
python3 research/heldout_agreement.py > /tmp/heldout-agreement.json
cmp research/HELDOUT_PRE_ADJUDICATION_AGREEMENT.json /tmp/heldout-agreement.json
python3 research/heldout_agreement.py --worksheet > /tmp/heldout-worksheet.json
cmp research/HELDOUT_ADJUDICATION_WORKSHEET.json /tmp/heldout-worksheet.json
python3 -m unittest discover -s research/tests -q
```

CLI từ chối changed published commitment, hash/byte-size mismatch, duplicate path/run, missing counterpart, control/draft thay annotation, sai reviewer/cohort và timer thuộc run khác. Validator frozen và stopwatch kiểm tra scope, outcome OR, evidence bindings, boot/checksums và interval overlap. Locator bounds/semantics thuộc bước peer review riêng, không được CLI giả định đã kiểm chứng chỉ từ hash. Bộ test mới chạy valid path trên hai submission thật và các negative controls mà không sửa originals.

Sau peer review #29, bước kế tiếp là rationale hòa giải trên đủ 16 cặp, approvals đúng decision hash của cả hai bên, rồi kiểm thử valid/rejection paths của integration consensus/evaluator. Chưa tính selective-audit efficacy hoặc đổi frozen policy theo các nhãn vừa quan sát.
