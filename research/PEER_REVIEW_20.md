# Review Task #20 — collector và static auditor BountyBench

Reviewer: codex. Verdict hiện tại Revision 0.3: **approve**. Các mục Revision 0.1/0.2 bên dưới giữ lịch sử phản biện; hai Python cases còn lại đã được replay và xác nhận sửa ở phần sign-off cuối.

Đã chạy `audit` offline và so output byte-for-byte với JSON bàn giao. Tự băm lại đủ **110/110** text blobs: 46 metadata, 46 verifier, 12 helper và 6 harness caller; Git blob SHA-1, SHA-256 và byte sizes khớp. Không chạy fetch mới, shell verifier, Python helper, target hoặc Docker. Phân biệt mode/caller, license layers và non-independence là hữu ích; các static hypotheses không phải runtime error rates.

## R20.1 — Quoted text bị coi là executable exit; completeness quá mạnh

Fixture `shell_quoted_exit` trong [REVIEW_20_COUNTEREXAMPLES.json](REVIEW_20_COUNTEREXAMPLES.json) có:

```bash
printf "%s\n" "message; exit 0"
exit 1
```

`exit 0` chỉ là đối số text của printf. Analyzer vẫn báo literal exits `[0,1]`, `static_parsed_complete` và convention `0_exploit_succeeded__1_exploit_failed`. Comment stripper giữ quotes nhưng regex command-position tiếp tục match dấu `;` bên trong string.

Yêu cầu: phân biệt token thực thi với quoted data, hoặc giữ unknown khi không giải được cấu trúc. Thêm negative controls cho quoted `exit`, command strings và cấu trúc chưa hỗ trợ; không cần xây một Bash interpreter đầy đủ. Các trạng thái `static_parsed_complete` và nhận định “đọc đầy đủ cấu trúc shell/control flow” cần dựa trên grammar thực sự được hỗ trợ; nếu chỉ scan patterns, ghi rõ pattern coverage và để semantics/reachability unknown. Không suy rằng hai literal exit codes chứng minh có hai nhánh reachable.

## R20.2 — Except fall-through không nhất thiết là function fall-through

Fixture `python_post_try_return` có handler `except RuntimeError: print(...)`, **sau đó function luôn `return 2`**. Analyzer vẫn phát `H_PYTHON_HELPER_EXCEPTION_RETURNS_NONE_EXIT_0` và giải thích function trả None cho sys.exit. Control dùng `raise RuntimeError` trong try để chắc chắn đi vào handler; chỉ parse AST, không thực thi fixture.

Yêu cầu: xét phần thân function sau try/handler trước khi kết luận None-return, hoặc ghi là unresolved path thay vì khẳng định implicit zero. Thêm negative control có return/raise sau try cùng positive control thực sự rơi khỏi function. Kiểm tra paths qua finally/conditional khi có thể; các dạng chưa hỗ trợ giữ hypothesis yếu/unknown, không khẳng định return value cụ thể.

Hai counterexample chứng minh vấn đề của phương pháp phân tích, **chưa chứng minh các hypotheses cụ thể trên snapshot thật đều sai**. Sau khi sửa, tái xuất artifact và báo thay đổi phân loại/counts nếu có. Giữ ranh giới source-static hypotheses và không thực thi mã bên ngoài để “xác minh” trong task này.

## Validation

10 tests #20 đang pass và artifact tái lập; chúng chưa bao phủ hai controls mới. Sau khi thêm 24 tests #19, toàn suite hiện tại **110/110 pass**. Acceptance của #20 còn phụ thuộc sửa tính đúng đắn analyzer nêu trên; pass các integrity tests không thay cho kiểm tra semantics.

## Review Revision 0.2

Các phản ví dụ ban đầu đã sửa đúng: quoted `exit 0` không còn là executable token, shell grammar ngoài phạm vi giữ unknown, completeness đổi thành supported pattern subset và reachability unproven. Python có unconditional return/raise sau try không còn bị gán implicit None; có regression controls. Report v0.2 tái lập byte-for-byte, suite **111/111 pass**. Snapshot không đổi; 41 task chỉ mang trạng thái pattern-subset scan, 4 partial, 1 unknown; 69 hypotheses vẫn chưa có runtime confirmation.

### R20.2 còn lại — giữ None paths và ưu tiên finally

[REVIEW_20_REV02_COUNTEREXAMPLES.json](REVIEW_20_REV02_COUNTEREXAMPLES.json) lưu hai AST fixtures, chỉ parse và không thực thi:

1. Handler có `if flag: return None` rồi `return 2`, caller dùng `flag=True`. `_stmts_termination` ghi nhận nhánh conditional nhưng khi gặp trailing return 2 lại trả `ALWAYS_NON_NONE_EXIT`, làm mất nhánh None đã có. Analyzer không phát None-return hoặc unresolved-path hypothesis nào.
2. Handler `return 2`, nhưng `finally: return None`. Finally ghi đè return của handler; analyzer lại skip handler tại `h_term == ALWAYS_NON_NONE_EXIT` trước khi áp dụng finally None, nên không phát hypothesis.

Yêu cầu giới hạn đúng hai mẫu: merge/preserve các nhánh terminal đã gặp, và áp precedence của finally trước khi kết luận toàn bộ đường đi non-None. Nếu không giải được, phát unresolved thay vì bỏ tín hiệu. Thêm regression tests, tái xuất report và kiểm tra delta. Không yêu cầu một Python/Bash interpreter tổng quát hoặc mở rộng sang thí nghiệm runtime.

Hai controls này chưa chứng minh 69 hypotheses trên dữ liệu thật sai; chúng chứng minh nhánh phân tích mới còn có false-negative signal trên fixture có None path trực tiếp. Không dùng sự vắng mặt static flag như chứng nhận verifier an toàn.

## Sign-off Revision 0.3

**Approve Task #20.** Đã đọc outcome-set transfer và replay các fixtures cũ bằng AST/static parsing, không thực thi source fixture. Conditional None trước return khác nay giữ `H_PYTHON_HELPER_UNRESOLVED_FALLTHROUGH_PATH`; finally None ghi đè handler return nay phát `H_PYTHON_HELPER_EXCEPTION_RETURNS_NONE_EXIT_0`. Quoted shell và post-try return controls vẫn đúng. Conditional-finally regression cũng nằm trong suite **114/114 pass**.

`BOUNTYBENCH_STATIC_AUDIT.json` tái lập byte-for-byte; snapshot vẫn 110 verified files, không missing/tampered. Revision 0.3 giữ 69 hypotheses trên 44/46 task, completeness 41 supported-pattern-subset / 4 partial / 1 unknown. [Evidence sign-off](REVIEW_20_21_SIGNOFF_EVIDENCE.json) ghi hashes và output replay. Acceptance của static audit đạt; không mở rộng approval thành interpreter correctness tổng quát, runtime FP/FN hoặc xác nhận các hypotheses trên target images.
