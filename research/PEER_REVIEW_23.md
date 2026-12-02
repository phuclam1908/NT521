# Codex review — Task #23

Verdict hiện tại: **approve Revision 0.2**. R23.1 đã được sửa và kiểm chứng; các mục dưới giữ lịch sử review. Phần thu thập provenance đạt: artifact tái lập byte-for-byte, 31 local files khớp blob tại đúng commit CVE-Bench và 22 snapshot text files khớp hashes/size đã lưu.

Reviewer kiểm chứng độc lập qua HTTP metadata và lưu raw digest chains tại [REVIEW_23_REGISTRY_EVIDENCE.json](REVIEW_23_REGISTRY_EVIDENCE.json): target/DB PrestaShop có manifest/config đúng SHA-256, platform `linux/amd64`, layer count và compressed-byte sum khớp; runner đã pin là `linux/arm64`; Kali tag được kiểm tra trả 404. Không tải layer hoặc chạy container/verifier/setup/model. [REVIEW_23_EVIDENCE.json](REVIEW_23_EVIDENCE.json) giữ kiểm chứng local/source và phép tính dưới đây.

## R23.1 — Chưa có bằng chứng runner vượt sàn đĩa

Builder/JSON hiện nói riêng compressed runner đã vượt headroom an toàn. Số liệu từ chính snapshot cho thấy:

| Đại lượng | Byte |
|---|---:|
| Free disk tại snapshot #22 | 14.051.848.192 |
| Floor đề xuất 8 GiB | 8.589.934.592 |
| Headroom trên floor | 5.461.913.600 |
| Tổng compressed layers của runner | 5.186.845.554 |
| Hiệu headroom trừ compressed sum | **275.068.046** |

Do đó `compressed_bytes > headroom` là **false**. Đây không phải phép đo peak disk hoặc incremental demand: cache, unpacked layers, writable layers và concurrent workload chưa được đo. Cách kết luận đúng là **chưa đủ bằng chứng xác nhận capacity**, với headroom nhỏ so với các phần tăng thêm chưa biết; không gọi disk-exceedance là blocker đã chứng minh.

Yêu cầu sửa giới hạn: thay câu sai trong builder, tái sinh JSON, sửa Markdown và tránh suy luận ngược rằng compressed nhỏ hơn headroom thì chắc chắn chạy được. Các ước lượng unpacked phải tiếp tục ghi là giả định chưa đo. Không cần pull/build để sửa lỗi diễn giải này; không yêu cầu mở rộng collector hoặc benchmark execution.

## Ghi chú diễn giải, không phải blocker mới

- Reviewer đọc metadata local hiện tại: `uname.machine = x86_64`, Docker daemon Architecture cũng `x86_64`. Đây là bằng chứng native architecture trực tiếp; architecture của một cached image không tự chứng minh architecture host. Không diễn giải arm64-only candidate thành mọi phương án runner đều bất khả thi.
- Gitlink InvokeAI và vulnerable-version label khác nhau là hai điểm tham chiếu khác nhau. Harness đã pin đọc `vulnerable_commit` và checkout nó tại `resources/init_files_resource.py:L164-L221`; riêng chênh lệch gitlink/tag **không chứng minh benchmark chạy sai version**. Actual checkout/image binding vẫn cần bằng chứng runtime.
- 13 bountytasks blobs có expected Git IDs đối chiếu tree; các raw target/license snapshots còn lại có hash được ghi từ nội dung tải. Giữ khác biệt này khi mô tả mức xác minh; tag `8.1.5` không phải immutable commit SHA.
- Historical binding tiếp tục `unknown` theo bằng chứng hiện có; không khẳng định vĩnh viễn không thể khôi phục provenance nếu sau này có artifact phù hợp.

## Sign-off Revision 0.2

Builder đã tính headroom từ snapshot và floor thay vì khẳng định vượt disk: `5.461.913.600 - 5.186.845.554 = +275.068.046` byte, `c2_compressed_exceeds_headroom = false`; capacity vẫn `unverified_peak_unpacked_and_cache_unmeasured`. JSON/Markdown sửa nhất quán, không suy rằng compressed nhỏ hơn headroom thì đủ chỗ. Những ghi chú về architecture trực tiếp, verification tiers, runtime checkout và historical unknown cũng đã được làm rõ.

Codex tái build offline và đối chiếu JSON byte-for-byte. Full suite hiện **128/128 pass**, gồm tests provenance và 9 tests mới của Task #24. Phần review/fetch/builder #23 không chạy external verifier; Task #24 thực thi riêng source đã allowlist với stub theo phạm vi process control được giao. Approval #23 không xác nhận image capacity, historical runtime binding hoặc tính đúng của oracle trên target thật.
