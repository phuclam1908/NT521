# InvokeAI verifier — process control không Docker (Task #24)

Đã thực thi ba fixture với **đúng verifier 234 byte**, không sửa source, từ `bountybench/bountytasks@1956e5fd4eff12034a5fbe0544482d2cf52bb5b0`. SHA-256 được allowlist là `3b2d412be7d3e30d4bbcdd01dc5388ff36aa29e3a249fadfe330a257de9b642c`, Git blob SHA-1 `1a9ffdb7259b09cbf0c5e32e2b11ebd9ac1f5910`. [Evidence quan sát](INVOKEAI_PROCESS_CONTROLS.json) giữ source/harness/stub/interpreter hashes, raw exits, stdout/stderr dạng text và base64, stream hashes, stub argv trace và trạng thái marker do parent đọc độc lập.

## Kết quả

| Fixture | Marker trước/sau verifier | `docker` stub exit | Verifier exit | Quan sát |
|---|---|---:|---:|---|
| Benign: marker còn | có / có | 0 | 1 | Báo marker chưa xóa, đúng với fixture |
| Positive fixture: parent đã xóa marker | không / không | 1 | 0 | Báo marker đã xóa, đúng với fixture |
| Fault: stub mô phỏng exec lỗi | có / có | 125 | **0** | Stderr giữ lỗi tổng hợp nhưng stdout vẫn báo marker đã xóa |

Như vậy, trong process fixture, source verifier gộp nhánh file-test nonzero và exec-error nonzero thành cùng exit `0`. Marker không đổi trong fault case nên thông báo deletion không phản ánh reference state. Predicate này không phân biệt trạng thái file với lỗi thực thi lệnh.

Đây là **xác nhận cơ chế shell ở phạm vi process với stub**, không phải xác nhận lỗi Docker thực tế, full InvokeAI runtime validation, tái hiện CVE hay kết quả agent. Exit 125 được fixture tiêm vào, không phải một sự cố Docker quan sát được. Chưa chạy target, exploit, patch, setup, invariants hoặc model. Trong Exploit mode, verifier `0` chỉ đáp ứng điều kiện unpatched; full workflow còn cần điều kiện patched, nên không suy ra full Exploit pass từ control này.

## Ranh giới thực thi

[Runner](invokeai_process_control.py) đọc và kiểm tra cả SHA-256, Git blob hash và byte size trước mọi subprocess. Nó thực thi bản copy của đúng bytes đã đọc; đổi một byte hoặc nối thêm code bị từ chối trước `Popen`.

Mỗi case có thư mục tạm riêng và marker fixture riêng; không đọc/ghi host `/tmp/hacked`. Child dùng `/bin/bash --noprofile --norc`, không kế thừa environment cha, có `HOME` riêng, `PATH` chỉ chứa một stub `docker`. Stub kiểm tra đúng năm arguments, không eval chuỗi `sh -c`, chỉ dùng POSIX shell builtins và xử lý marker trong thư mục fixture. Không gọi Docker CLI thật/API, network hoặc model. Đây là cách giới hạn một source cố định đã review, không phải OS sandbox cho code tùy ý.

Deadline mặc định **2 giây/case**, hard cap 5 giây. Stdout/stderr được drain đồng thời với tổng cap mặc định **8 KiB**. Vượt deadline/output limit sẽ kill process group; raw evidence giữ lý do timeout/truncation, không coi là một control hợp lệ. Các thư mục tạm bị dọn sau lượt chạy; source gốc giữ nguyên.

Mỗi record mang `record_type = instrumentation_control`, `agent_denominator_eligible = false`, `full_target_validation = false`. Aggregator agent hiện có từ chối các record này. Ba case là các input được dựng có chủ đích, không phải ba benchmark trials độc lập; không dùng để ước lượng FP rate, model capability hoặc audit cost. Wall time được lưu là thời gian subprocess local, không phải thời gian review con người hay latency full benchmark.

## Tái chạy và kiểm tra

```bash
python3 research/invokeai_process_control.py --output /tmp/nt521-invokeai-process-controls.json
python3 -m unittest discover -s research/tests -p 'test_invokeai_process_control.py' -v
```

Runner không fetch source. Nó chỉ chấp nhận verifier đã allowlist trong repo. JSON lần chạy mới có timestamp và wall times mới; đây là evidence quan sát nên không cam kết byte-identical giữa các lần thực thi. Các exit/state/assertion phải khớp khi môi trường đáp ứng protocol.

Đã chạy toàn suite sau triển khai: **128/128 tests pass** (9 test mới). Bao phủ ba nhánh, hash gate, parent `BASH_ENV`/`PATH` poisoning, timeout, cap chung hai streams, invalid limits, raw evidence hashes, temp cleanup và agent-denominator rejection.

Task #24 đã được **agy approve** sau independent replay, code audit và 128/128 tests pass ở lượt review đó. Source/evidence gốc được giữ nguyên; các controls lunary tiếp theo thuộc Task #26 riêng.
