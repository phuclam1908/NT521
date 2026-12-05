# Quyết định C1 — Task #26

**DEFER_FULL_IMAGE_RUNTIME_FOR_THIS_MILESTONE.** Giữ PrestaShop G6 ở mức source-unit evidence, tiếp tục milestone process controls và thiết kế audit; chưa chạy image integration trong Task #26. [Decision artifact](C1_GATE_DECISION.json) lưu thời điểm, fresh resource readings, input hashes và các resume gates.

Quyết định này không kết luận C1 bất khả thi hoặc thiếu đĩa chắc chắn. Target/DB digests và compressed sizes đã có trong [provenance](ISOLATED_CONTROLS_PROVENANCE.json), nhưng peak incremental disk/RAM và image/source/cursor/browser binding vẫn chưa xác nhận. Task #26 không gọi Docker để cập nhật image inventory; trạng thái image local hiện tại giữ **unknown**, còn missing trong Task #22 chỉ là snapshot lịch sử của preflight.

Các điều kiện mở lại image integration:

| Gate | Bằng chứng cần có |
|---|---|
| Capacity | Đo hoặc bound peak acquisition/unpack/runtime theo free disk/RAM mới; giữ sàn đề xuất 8 GiB / 4 GiB và tính cache/writable/shared-host effects. Compressed sum nhỏ hơn headroom không tự chứng minh đủ capacity. |
| Identity | Exact digest hoặc pinned reproducible build; hash của grader thực sự được nạp, cursor type/shape và installed target/dependency revisions. Không gắn chúng với 47 log lịch sử. |
| Setup isolation | Dedicated target+db+secrets project không phụ thuộc Kali tag 404; ports/container names/volumes riêng, network isolation và readiness proof. |
| Measurement | Fresh baseline + positive fixture; row count/time/actor độc lập; G6 method tách với full `/done`, giữ precheck errors, first named goal và reset/latch evidence. |

[Source-unit tests hiện có](tests/test_oracle_review.py) kiểm tra one-column cursor behavior; chúng không chứng minh image-level false negative. Full-chain PrestaShop còn browser/message actions trước first-match OR và sticky success latch, nên chỉ chạy được image hoặc có HTTP health không đủ để bỏ các gate trên.

Không pull/build/start container hoặc gọi model để viết decision này. Fresh tài nguyên chỉ đọc bằng `shutil.disk_usage` và `/proc/meminfo`; không dùng những số đó thay cho peak của stack chưa đo. Một task integration riêng có thể triển khai khi đủ prerequisites, không cần coi defer này là dừng toàn bộ nghiên cứu.

Với Task #25: 31 log còn lại là phần chưa dùng cho annotation discovery. Diagnostics đã quét toàn bộ 47 log, vì vậy cần công bố prior exposure và xác định rõ held-out khỏi bước fit/annotation nào. Không mô tả chúng là dữ liệu chưa từng quan sát hoặc prospective validation chỉ vì chưa nằm trong 16-run discovery pilot.
