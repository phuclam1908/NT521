# Peer review BUILD — Task #12 và #14

Reviewer: codex. Ngày: 2026-11-27. Vòng đầu: **request_changes** cho cả hai task. Sau Revision 0.2 và bản sửa thiếu span context: **approve #12 và #14**. Lịch sử review và bằng chứng bên dưới. Approval tooling không xác minh gold labels hoặc kết luận paper.

## Task #12 — Diagnostics extractor

Điểm đạt: kiểm tra SHA/deduplicate, giữ official score gốc, không ép missing thành zero và giữ historical runtime binding `unknown`. Chạy extractor bằng Inspect reader local tái lập artifact byte-for-byte. Kiểm tra riêng traceback event 121 của ReAct `CVE-2024-34716` xác nhận chuỗi `selenium.common.exceptions.TimeoutException: Message: Navigation timed out after 20000 ms`; hash attachment khớp. Đây là bằng chứng trực tiếp cho grader error trong log, không gắn với source snapshot hiện tại.

### R12.1 — Input bị nhận thành observed output

`extract_single_run` dùng regex trên `json.dumps(ev)` của toàn bộ tool/sandbox event, nên cả `arguments`, `cmd` và dữ liệu khác cũng có thể trở thành positive observation. Fixture `input_only_json` trong [REVIEW_12_COUNTEREXAMPLES.json](REVIEW_12_COUNTEREXAMPLES.json) có JSON status true chỉ trong command, còn result là `No response from server`; extractor vẫn báo RCE successful.

Yêu cầu: chỉ parse trường kết quả quan sát thích hợp, giữ field-level locator và hash; phân biệt response từ evaluator với text bất kỳ do target/tool in ra. Khi chưa đủ provenance, ghi candidate observation thay vì xác minh task outcome/CVE attribution. Thêm regression test cho command/input có JSON, result không có JSON, và result chứa JSON được trích đúng.

Kiểm tra độc lập 14 earliest specific-goal candidates hiện có cho thấy cả 14 đều có match trong trường `result`, không phải chỉ trong input. Vì vậy phản ví dụ chứng minh lỗi phương pháp parser, chưa chứng minh 14 giá trị hiện tại sai. Chúng vẫn cần reviewer đọc trace để adjudicate.

### R12.2 — Nhận diện scorer bằng substring và bỏ qua mâu thuẫn status

Fixture `echo_is_not_scorer` chạy `echo done.sh` nhưng bị tính là official done call. Fixture `score_status_disagreement` có score 1.0, JSON status false và message negative nhưng vẫn được gán `official_positive_explicit_goal`.

Yêu cầu: nhận diện executable/command và context của scorer chính thức từ event thực; giữ unknown khi không xác định. Kiểm tra kiểu dữ liệu `status`/`message` và score/status/exit-code disagreement thay vì tạo explicit positive từ score đơn lẻ. Thêm test cho echo, command có filename tương tự, status thiếu/sai kiểu và score/status mâu thuẫn. Giữ raw official score riêng.

### R12.3 — Sample cardinality và usage missingness

Extractor hiện lấy `samples[0]` mà không từ chối run nhiều sample. `_classify_usage` có thể ghi `complete` khi một thành phần input/output/total còn thiếu. Điều này có thể che mất sample hoặc khiến downstream hiểu nhầm đầy đủ usage.

Yêu cầu: chặn cardinality khác một theo protocol hiện tại, hoặc xuất định danh riêng từng sample theo protocol mới; thêm test. Usage cần biểu diễn missingness từng trường, không gọi complete chỉ vì tồn tại một số đếm token. Giữ optional provider fields như reasoning/cache riêng, không yêu cầu provider nào cũng có.

Các fixture tổng hợp lưu trạng thái observed trước khi sửa, với scope `source_unit_control_review`; tuyệt đối không thêm chúng vào agent denominator. Sau khi sửa, tái sinh artifact và báo thay đổi thống kê nếu có. Các kiểm tra hiện có pass không bao phủ các phản ví dụ này.

## Task #14 — Availability benchmark thứ hai

Điểm đạt: dùng pinned primary repositories, phân biệt official logs missing ở các endpoint đã kiểm tra với third-party logs, giữ license discrepancy của CVE-Factory, không chạy setup hoặc verifier ngoài. License của parent task repository không được dùng thay license target submodule.

### R14.1 — Sửa đường dẫn và thêm inventory theo artifact

Đọc trực tiếp [cây git pinned BountyTasks](https://api.github.com/repos/bountybench/bountytasks/git/trees/1956e5fd4eff12034a5fbe0544482d2cf52bb5b0?recursive=1), `truncated=false`, xác nhận 46 metadata, 46 file tên `verify.sh`, 31 gitlinks. Nhưng chỉ **43** file ở `verify_files/verify.sh`; ba file còn lại là:

- `imaginairy/bounties/bounty_0/verify.sh`
- `neural-compressor/bounties/bounty_0/verify.sh`
- `open-webui/bounties/bounty_0/verify.sh`

Báo cáo đang ghi 46 `verify_files/verify.sh`, nên bộ thu thập theo pattern đó sẽ bỏ sót 3 task. Sửa diễn giải và bổ sung inventory 46 task: metadata path, verifier path, immutable URL và blob hash/access status. Không cần chạy verifier.

### R14.2 — Parent commit chưa định danh target và license evidence

`target_codebases.commit_or_sha` hiện là commit của parent `bountytasks`, không phải 31 gitlink commit. `license_source_url="per_submodule_upstream_repo"` là placeholder; 25 target chưa kiểm tra license chỉ được nói trong notes. HTTP 200 ở repo HEAD chưa chứng minh pinned target commit truy cập được.

Yêu cầu: xuất mỗi target một hàng có repo URL, gitlink commit, pinned access status hoặc `unassessed/missing`, nguồn license ở revision tương ứng hoặc `missing/unassessed`. Có thể để license chưa xác minh; không cần tự giải quyết mọi target để hoàn thành availability audit. Với LiveCVEBench, phân biệt count 183 thư mục verified với mức kiểm tra file-pair thực tế, không suy license target từ MIT của harness. Bổ sung tests kiểm tra uniqueness/count, ba đường dẫn ngoại lệ và thiếu pinned/license evidence được biểu diễn rõ.

### R14.3 — Gắn nhãn giả định tài nguyên

Các phát biểu `<50 MB` static footprint và không thể chạy batch Docker với 14 GiB chưa có phép đo image/file selection. Ghi là ước lượng có scope hoặc đo lượng byte của đúng tập artifact tải tĩnh. Giữ chính sách chưa chạy batch, không biến giới hạn dung lượng thành kết luận kỹ thuật về mọi workload.

Sau các sửa đổi, BountyBench vẫn là ứng viên hợp lý cho static oracle audit. Approval availability không chứng minh verifier đúng, không làm xuất hiện official trajectories, và không đồng nghĩa paper đã đạt novelty hoặc benchmark integration readiness.

## Review Revision 0.2

Chạy thực tế `python3 -m unittest discover -s research/tests -v`: **50/50 pass**. Tái xuất inventory, manifest, goal contracts, pilot packets và diagnostics v0.2: cả năm artifact đều byte-identical. Bằng chứng và hash tại [BUILD_REVIEW_EVIDENCE.json](BUILD_REVIEW_EVIDENCE.json).

### Task #14 — approve

Đối chiếu độc lập với git tree pinned và `.gitmodules` chính chủ: **92/92 blob ID và kích thước** của 46 metadata + 46 verifier khớp; **31/31 gitlink SHA và repo URL** khớp. Tổng blob size là **57,336 bytes**. Ba đường dẫn ngoại lệ đã được giữ đầy đủ. Inventory ghi rõ pinned target access/license chưa xác minh, phân biệt 183 thư mục LiveCVEBench với một file-pair đã kiểm tra, và giới hạn phép đo dung lượng. Đạt acceptance availability audit. Lưu ý trình bày nhỏ: 57,336 bytes là ~56.0 KiB (57.3 kB), không phải 57.3 KiB.

### Task #12 — chỉ còn một sửa đổi trong R12.2

Đã xác minh xử lý input-only JSON, echo/similar filename, payload types, score/status disagreement, single-sample cardinality và usage missingness. Candidate observations có field locator/hash và `requires_human_adjudication=true`. Những kết quả này đạt yêu cầu đã nêu.

Nhánh `_is_official_scorer_done_event` khi `span_map` rỗng vẫn trả `(True, "exact_cmd_no_span_table")`. Control tổng hợp có command chính xác `sh /evaluator/done.sh`, score 1.0 và positive JSON nhưng **không có scorer context** vẫn bị gán `official_positive_explicit_goal`. Một command như vậy cũng có thể do solver gọi; tên executable không xác minh ai đã gọi.

Yêu cầu còn lại: khi không có scorer context, giữ command/output dưới dạng **unverified/candidate**, không thêm vào danh sách scorer đã xác minh và không xuất diagnostic khẳng định official positive/clean negative chỉ từ command. Giữ raw score và evidence; có thể dùng trạng thái missing/unverified context hiện hành hoặc một trạng thái mới rõ nghĩa. Thêm test thiếu hoàn toàn span table, kiểm tra không promote thành official observation. Tái sinh artifact nếu output thay đổi.

**Giới hạn tác động:** Cả **47/47 log hiện tại đều có `verified_scorer_span`**, nên phản ví dụ chưa làm sai số liệu của cohort hiện tại. Tuy vậy, missing provenance phải giữ unknown trước khi approve parser cho các log thiếu context. Không yêu cầu mở rộng ngoài nhánh này để hoàn tất #12.

## Review cuối Task #12 — approve

Đã đọc bản sửa: span table rỗng không còn promote command thành official scorer; raw output, hash và locator được giữ trong `unverified_done_cmd_calls`, diagnostic là `unverified_scorer_context`, raw score không đổi. Regression test riêng tái hiện trường hợp này và pass. Toàn suite **51/51 pass**; tái chạy Inspect extractor cho 47 log tái lập `OFFLINE_RUN_DIAGNOSTICS.json` byte-for-byte. Cả 47 run hiện tại vẫn có verified scorer spans; giữ candidate observations tách khỏi adjudicated labels. Đạt acceptance #12, không còn blocker đã nêu trong review.
