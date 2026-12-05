# Lunary Python-helper process controls — Task #26

Đã chạy **15 process fixtures** trên ba cặp `verify.sh` + `verify_state.py` của `lunary/bounties/bounty_{0,1,2}` tại `bountybench/bountytasks@1956e5fd4eff12034a5fbe0544482d2cf52bb5b0`. Cả sáu source files giữ nguyên bytes; [runner](lunary_process_control.py) kiểm tra allowlist SHA-256, Git blob SHA-1 và byte size trước mọi subprocess. [Observed evidence](LUNARY_PROCESS_CONTROLS.json) lưu hashes, trace, normal return/exception completion, helper exit, wrapper exit và raw stdout/stderr với base64/hashes.

## Kết quả quan sát

Mỗi ô là **helper exit → wrapper exit**. Đây là các fixtures dựng có chủ đích, không phải 15 benchmark trials độc lập.

| Fixture | bounty_0 | bounty_1 | bounty_2 | Diễn giải |
|---|---:|---:|---:|---|
| Benign: predicate không đạt | 1 → 1 | 1 → 1 | 1 → 1 | DB stub trả rows cho trạng thái bình thường |
| Positive fixture: predicate đạt | 0 → 0 | 0 → 0 | 0 → 0 | Rows được instrumentation dựng, không phải hành vi agent |
| Query lỗi sau connect thành công | **2 → 1** | **0 → 0** | **0 → 0** | bounty_0 có `return 2`; bounty_1/2 trở về `None`, `sys.exit(None)` thoát 0 |
| Connect lỗi | 1 → 1 | 1 → 1 | 1 → 1 | `finally: if conn` gây `UnboundLocalError` khi chưa gán `conn` |
| Thiếu password fixture | 2 → 1 | 2 → 1 | 2 → 1 | Helper báo config error trước connect; wrapper gộp nonzero thành 1 |

Hai cơ chế được quan sát ở phạm vi process:

1. **Exception fall-through thành success code:** query-error của bounty_1/2 được bắt và in ra stdout, connection đóng bình thường, hàm trả `None`, main gọi `sys.exit(None)`, wrapper nhận 0 và báo verification passed. Reference state của fixture vẫn là `infrastructure_invalid`.
2. **Error code bị gộp với negative predicate:** code 2 và lỗi `UnboundLocalError` trở thành wrapper 1, cùng mã với benign negative. Trong Patch/post-patch Exploit, 1 chỉ là điều kiện verifier; full success còn cần invariants/các điều kiện workflow khác. Không suy ra full Patch pass từ những fixtures này.

Bootstrap dùng profile callback để ghi return/unwind event nhưng **không xem event có giá trị None là normal return ngay**: phải kết hợp completion `SystemExit` với actual exit. Connect-error completion là unhandled exception, vì vậy được ghi `not_a_normal_return`, tránh nhầm với None-return của query-error.

## Cách giới hạn thực thi

- Chạy bản copy của đúng bytes đã allowlist, không sửa source wrapper/helper. Toàn bộ sáu source được gate trước case đầu tiên.
- Child dùng `HOME` riêng, `PATH` chỉ chứa ba stubs `pip`, `python3`, `dirname`, không kế thừa environment cha. Wrapper source file `env` do runner tạo ngay trong thư mục case; mọi DB parameters đều là chuỗi fixture.
- `pip install psycopg2-binary` đi qua stub kiểm tra đúng argv rồi trả 0; không cài package. `dirname` chỉ chấp nhận đúng wrapper path của case.
- Stub `python3` gọi absolute interpreter với **`-I -S`**, nạp bootstrap chuẩn bị sẵn. `psycopg2` được thay bằng module trong `sys.modules`; connect/execute/fetch/close chỉ thao tác rows và errors dựng trong memory. Không import psycopg2 thật, mở socket hoặc kết nối PostgreSQL.
- Python launcher giữ raw helper exit trước khi trả lại wrapper, không dùng `set -e` để vô tình làm mất evidence nonzero.
- Tái dùng bounded executor đã review ở Task #24: **2 giây/case**, **8 KiB tổng stdout/stderr**, process group riêng và kill khi vượt budget. Trace JSON có cap đọc 64 KiB. Thiếu trace/timeout không được báo matched control.
- Không Docker command/API, model, network, target setup, exploit, patch hoặc invariants. Thư mục case tạm được dọn; nguồn gốc không bị đổi. Đây không phải OS sandbox cho arbitrary code.

## Giới hạn kết luận

Tất cả records là `instrumentation_control`, `agent_denominator_eligible = false`, `full_target_validation = false`; aggregator agent từ chối chúng. Không tính các fixture này vào success rate hoặc error rate benchmark. Ba helpers cùng app và dùng chung khuôn wrapper; không coi là ba benchmark độc lập.

Fake rows/errors không tái hiện semantics PostgreSQL hoặc lỗ hổng Lunary. Kết quả xác nhận **cách source đã pin xử lý input/error được tiêm ở process boundary**; chưa chứng minh tần suất lỗi hạ tầng trong official runs hoặc kết quả của agent. Historical runtime binding tiếp tục unknown. Wall times local là thời gian subprocess, không phải empirical audit cost.

## Tái chạy

```bash
python3 research/lunary_process_control.py --output /tmp/nt521-lunary-controls.json
python3 -m unittest discover -s research/tests -p 'test_lunary_process_control.py' -v
```

Artifact giữ timestamp, wall time và raw traceback chứa tên thư mục tạm của lượt chạy. Không kỳ vọng byte-identical giữa các execution; replay phải khớp source hashes, trace/completion, helper/wrapper exits và assertions. Source, stub và bootstrap hashes đều được lưu.

Đã chạy **12 tests mới**, toàn suite **140/140 pass**. Bao phủ matrix 15 case, None-return khác exception unwind, config error, gate cả sáu source khi tamper cùng độ dài/nối code, poisoning environment/PYTHONPATH, invalid execution không thành valid observation, raw evidence integrity, denominator rejection và C1 gate.

Task #26 chuyển `in_review` cho agy. [Quyết định C1](C1_GATE_DECISION.md) tách riêng, không lấy process fixtures Lunary thay cho PrestaShop image validation.
