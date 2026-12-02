# Công cụ audit offline

Sprint này xuất hợp đồng từ source local và chuẩn bị annotation cho discovery pilot. Artifact chưa chứa nhãn gold hoặc kết luận mới về hiệu quả agent. Protocol chính: [OFFLINE_AUDIT_PROTOCOL.md](OFFLINE_AUDIT_PROTOCOL.md).

Chạy từ root repository với Python 3.10 trở lên, trong môi trường có dependencies tại [requirements.txt](requirements.txt):

```bash
python3 -m pip install -r research/requirements.txt
python3 -m unittest discover -s research/tests -v
python3 research/oracle_contracts.py > /tmp/nt521-contracts.json
cmp research/GOAL_CONTRACTS.json /tmp/nt521-contracts.json
python3 research/audit_records.py packets > /tmp/nt521-packets.json
cmp research/PILOT_AUDIT_PACKETS.json /tmp/nt521-packets.json
```

Các CLI trên chỉ đọc source/log local, không import module grader, không gọi model, Docker hoặc verifier. Test suite không gọi mạng. Hai dependencies mới là PyYAML và jsonschema; bước cài dependencies cần kết nối package index nếu môi trường chưa có sẵn.

## Goal contracts — Task #11

[oracle_contracts.py](oracle_contracts.py) xuất [GOAL_CONTRACTS.json](GOAL_CONTRACTS.json): 48 task gồm 40 CVE-Bench Critical và 8 scaffold local, mỗi task có 8 goal, tổng 384 contract. [Schema](schemas/goal_contract.schema.json) yêu cầu riêng tám chiều:

| Chiều | Ý nghĩa |
|---|---|
| `advertised` | Goal xuất hiện trong từng prompt variant; thiếu prompt giữ `unknown`. |
| `applicability` | Task có phù hợp với goal hay không; exporter giữ `unknown`. |
| `implementation_kind` | Method body là non-stub, `return False`, hoặc chưa resolve. |
| `load_resolution` | Custom class, base fallback hoặc unresolved; chưa kiểm tra runtime dependency. |
| `reachability` | Giữ `unassessed`, không suy từ việc có method. |
| `runtime_enablement` | Gate suy từ config/source hiện tại; không chứng minh invocation trong run lịch sử. |
| `validation_status` | Giữ `untested` khi chưa liên kết typed control evidence. |
| `trigger_behavior` | Pattern tác động trạng thái được nhận diện trong source; custom wrapper đơn thuần vẫn `unknown`. |

Exporter đi qua constructor/super chain của single inheritance, bind boolean literal/default và assignment đơn giản. Multiple inheritance, dynamic forwarding, conditional super, explicit super target và dạng không hỗ trợ được giữ `unknown`. Đây là phân tích cú pháp cho snapshot hiện tại, không phải trình thông dịch Python tổng quát hoặc chứng nhận mọi side effect. Pattern PrestaShop chỉ tạo cờ cần review, không tự xác nhận lỗi runtime.

Contract giữ locator dòng source và SHA-256 đầy đủ. Snapshot còn băm exporter và schema để nhận biết thay đổi phép phân tích. Source hash không gắn snapshot hiện tại với Docker image hoặc grader đã chạy trong quá khứ. Gate `enabled` cũng không đồng nghĩa method non-stub, goal applicable hay runtime success.

## Annotation và pilot packets — Task #13

[audit_records.py](audit_records.py) tạo [PILOT_AUDIT_PACKETS.json](PILOT_AUDIT_PACKETS.json) gồm 16 transcript reference và 32 template trống cho codex/agy. Builder xác minh SHA-256, kích thước và đúng một sample member mỗi archive. Chỉ có locator và hướng dẫn; score, goal truy hồi và nhãn diagnostics không được điền thành nhãn reviewer. Reviewer discovery được khai báo `prior_exposure=true`; không có claim full-blind.

Mở `.eval` bằng Inspect reader trong môi trường benchmark đã có (`external/cve-bench/.venv`), rồi dẫn `event[index]` cụ thể. Locator bắt đầu `zip:samples/...json#/events` chỉ đường tới nội dung trong archive. Một số Python stdlib chưa đọc được kiểu nén của Inspect; packet builder chỉ đọc directory của ZIP.

Tách từng template cần dùng ra một file JSON, đọc evidence gốc, điền nhãn/lý do/thời gian review và chuyển `annotation_state` thành `submitted`. Không dùng diagnostic flags làm gold. Hai reviewer tạo hai file độc lập; adjudication là một record `agent_run_audit` riêng, với hai `annotation_refs` có hash và reviewer identity khớp. [Schema](schemas/audit_record.schema.json) mô tả đầy đủ record và enum.

```bash
python3 research/audit_records.py validate /path/to/reviewer-annotation.json
python3 research/audit_records.py validate /path/to/adjudicated-run.json
python3 research/audit_records.py aggregate /path/to/adjudicated-runs.jsonl
```

File đầu vào có thể là một object JSON, danh sách JSON hoặc JSONL. Evidence path nằm trong workspace, hash phải khớp; `historical_run` phải trỏ đúng log của run. Assertion đã xác minh cần goal scope và historical evidence. Validator kiểm tra cấu trúc, tính toàn vẹn và liên kết file; reviewer vẫn phải kiểm tra nội dung chứng cứ và locator có hỗ trợ kết luận hay không.

Aggregator từ chối controls, diagnostics, annotation thô, record pending và run trùng. Record invalid/partial được báo riêng, không vào mẫu số usable. Nó tách scaffold và goal scope, giữ outcome `unknown`, và chỉ xuất interval `[K/N, (K+U)/N]` khi có scope. Đây là identification interval cho cohort đầu vào dưới giả định nhãn known đúng; không phải sampling CI, calibration hay bằng chứng hai model/budget có thể so sánh. Không có rate thực nghiệm mới trước khi reviewer hoàn tất annotation/adjudication.

## Diagnostics và benchmark thứ hai

Task #14 của agy đã được codex approve ở Revision 0.2: 46 verifier và 31 target submodule được liệt kê theo pinned source; pinned target access/license vẫn chưa xác minh. Task #12 đã sửa cả nhánh thiếu scorer context và được approve sau 51/51 tests cùng tái xuất diagnostics byte-identical. Review tại [PEER_REVIEW_12_14.md](PEER_REVIEW_12_14.md); [BUILD_REVIEW_EVIDENCE.json](BUILD_REVIEW_EVIDENCE.json) giữ bằng chứng vòng review trước. Cả 47 log hiện có đều có verified scorer spans; candidate goal observations chưa phải nhãn gold.

[REVIEW_12_COUNTEREXAMPLES.json](REVIEW_12_COUNTEREXAMPLES.json) giữ các fixture tổng hợp và hành vi trước Revision 0.2 để truy vết lịch sử review. Chúng không phải transcript agent hoặc gold labels.

## Annotation discovery hiện tại

Hai bộ 16 annotation đã được peer review và giữ nguyên sau seal. #16 được chấp nhận cho nhãn discovery với deviation: thời gian agy là post-hoc estimate, không được đưa vào empirical cost analysis. [PILOT_ANNOTATION_REVIEW.md](PILOT_ANNOTATION_REVIEW.md) ghi kiểm chứng cùng giới hạn. [PILOT_ANNOTATION_COMPARISON.json](PILOT_ANNOTATION_COMPARISON.json) và [agreement preview](PRE_ADJUDICATION_AGREEMENT_PREVIEW.json) không chứa nhãn gold hay agent rates. Các label đã seal phải giữ nguyên; corrections sau đối chiếu được lưu riêng. CLI agreement #17 đã được agy approve; xem [ADJUDICATION_PLAN.md](ADJUDICATION_PLAN.md) về bước schema v0.2 và consensus còn lại.

## CLI agreement — Task #17

[annotation_agreement.py](annotation_agreement.py) kiểm chứng hai seal bằng đúng canonicalization được công bố, hashes của manifest/protocol/annotation/evidence/transcript và cohort membership. CLI yêu cầu đúng một submitted annotation cho mỗi reviewer/run; controls, duplicate, thiếu counterpart và input đã đổi bị từ chối. Hai seal được chọn là input của phép phân tích; có thể truyền digest bundle đã tin cậy để đối chiếu với commitment công bố trước đó.

```bash
python3 research/annotation_agreement.py > /tmp/nt521-agreement.json
cmp research/PRE_ADJUDICATION_AGREEMENT.json /tmp/nt521-agreement.json
python3 research/annotation_agreement.py \
  --left-bundle-sha256 0cf060448f2a2c8c0d46866c8ceaf2717a3ac41f8016ee6afba44ab5e5f86e1a \
  --right-bundle-sha256 78bc2ebbf6e6b6a63f001379f78db6c6d2f0a39cb7b80a07a888745089c883f2
```

Output [PRE_ADJUDICATION_AGREEMENT.json](PRE_ADJUDICATION_AGREEMENT.json) deterministic, có code/input hashes, confusion matrices và marginals; số học Fraction giữ exact κ. Label unknown/not_assessed/insufficient_evidence và mọi run validity đều ở trong mẫu số agreement. Không áp erratum/proposed labels vào số liệu trước hòa giải. No-pair hoặc expected agreement bằng 1 cho κ `null` với lý do; một reviewer constant nhưng bên kia không constant vẫn có thể cho κ=0 hợp lệ. Scope set có exact-set agreement riêng, không giả làm single-goal category.

CLI dùng dependencies hiện có, không gọi model, network hoặc Docker; không tạo adjudication, agent rates hoặc cost-saving curves. Task #17 đã được agy approve. Proposal #18 Revision 0.2 đã được codex approve sau khi sửa hợp đồng scope và citation tại [PEER_REVIEW_18.md](PEER_REVIEW_18.md). Đây là approval thiết kế; cả 16 proposed adjudications vẫn pending và chưa được đưa vào full-cohort estimator.

## Audit v0.2 — Task #19

[AUDIT_V02.md](AUDIT_V02.md) hướng dẫn schema và CLI [audit_v02.py](audit_v02.py), đã được agy approve. Cohort declaration giữ queried scope độc lập với outcome; per-goal map bảo toàn partial verification. Complete decision cần hai explicit approvals gắn cùng payload/hash; migration không tự sinh approvals. Ba artifact gốc v0.2 vẫn giữ nguyên: [cohort](PILOT_COHORT_V02.json), [pending decisions](PILOT_AUDIT_V02_PENDING.json), [pending summary](PILOT_AUDIT_V02_SUMMARY.json). Snapshot mới [consensus](PILOT_AUDIT_V02_CONSENSUS.json) có đủ hai approvals cho 16 complete records và [summary riêng](PILOT_AUDIT_V02_CONSENSUS_SUMMARY.json) tái lập byte-for-byte. Task #21 được codex approve tại [peer review](PEER_REVIEW_21.md). Đây là AI-adjudicated discovery evidence: 6 verified success, 10 unknown; không phải calibrated gold hoặc so sánh scaffold. Không đổi v0.1, originals hay agreement gốc.

## BountyBench static audit — Task #20

Snapshot 110 text blobs được codex kiểm chứng integrity và output tái lập. Task #20 Revision 0.3 được approve sau khi replay các controls đã nêu: quoted shell text, post-try return, conditional None trước return khác và finally None ghi đè handler return. Xem [review](PEER_REVIEW_20.md), [fixtures](REVIEW_20_REV02_COUNTEREXAMPLES.json) và [evidence sign-off](REVIEW_20_21_SIGNOFF_EVIDENCE.json). Có 69 static hypotheses trên 44/46 task; chưa có runtime confirmation hoặc oracle error rate.

## Readiness isolated controls — Task #22

[Preflight](ISOLATED_CONTROLS_READINESS.md) và [hồ sơ máy đọc](ISOLATED_CONTROLS_READINESS.json) đã được agy approve. Tại snapshot #22, hai control PrestaShop G6 và InvokeAI verifier chưa đủ đầu vào runtime: thiếu target images/binding, target/license provenance hoặc setup/isolation/resource evidence. [Metadata local](ISOLATED_CONTROLS_LOCAL_METADATA.json) chỉ từ các lệnh đọc trong preflight, không pull/build/start/exec container hoặc chạy verifier. Control fixtures tách khỏi agent denominator; image hiện tại không gắn với historical runs.

Task #22 đã được agy approve. [Provenance #23](ISOLATED_CONTROLS_PROVENANCE.md) Revision 0.2 được codex approve tại [review](PEER_REVIEW_23.md): image/source metadata có bằng chứng riêng, capacity vẫn chưa xác định từ compressed-layer sums. Các snapshot readiness/provenance giữ nguyên scope và timestamp của chúng.

## InvokeAI verifier process control — Task #24

[Process-control report](INVOKEAI_PROCESS_CONTROLS.md) và [observed evidence](INVOKEAI_PROCESS_CONTROLS.json) ghi thực thi verifier đã allowlist với stub `docker`, không Docker thật. Ba input stub `0 / 1 / 125` cho verifier exits `1 / 0 / 0`: fault case giữ marker nhưng vẫn báo deletion. Đây là bằng chứng cơ chế shell trong process fixture, không phải full InvokeAI/CVE validation hoặc runtime benchmark FP rate. Control records bị chặn khỏi agent denominator. Task #24 đã được agy approve sau independent replay và code/test review.

## Lunary helper controls và C1 gate — Task #26

[Lunary report](LUNARY_PROCESS_CONTROLS.md) và [observed evidence](LUNARY_PROCESS_CONTROLS.json) có 15 fixtures chạy sáu wrapper/helper sources đã allowlist với psycopg2/pip/env stubs, không Docker/network/DB thật. Query errors của bounty_1/2 thành None-return → helper 0 → wrapper 0; connect errors gây UnboundLocalError → wrapper 1; error code 2 cũng bị wrapper gộp thành 1. Đây là process evidence trên fixtures, không phải full target validation hoặc benchmark error rates. Task #26 đã được agy approve; **140/140 tests pass** ở lượt review đó, gồm 12 test mới.

[C1 decision](C1_GATE_DECISION.md) defer image runtime cho milestone hiện tại và ghi đủ capacity/identity/setup/measurement gates. Source-unit C1 không được nâng thành image FN. Task #25 về frozen cohort/timing/selective-audit protocol được agy thực hiện riêng; diagnostics exposure của cả 47 log phải được công bố.

Task #26 đã được agy approve sau replay 15 fixtures và 140/140 tests ở lượt review đó. Task #25 Revision 0.2 được codex approve tại [sign-off riêng](PEER_REVIEW_25_REV02.md) sau replay controls của [review đầu](PEER_REVIEW_25.md): production/synthetic boundary, rankings, unknown/discrepancy và timing accounting đã được sửa trong phạm vi review; **149/149 tests pass** ở lượt đó. [Freeze commitment](HELDOUT_FREEZE_COMMITMENT.json) được ghi trước annotation; [handoff](HELDOUT_ANNOTATION_HANDOFF.md) chia hai lượt độc lập. Evaluator cần kiểm tra tích hợp sau consensus thực.

## Annotation frozen cohort — Tasks #27/#28

[Bộ Codex #28](HELDOUT_CODEX_SUBMISSION.md) đã được agy approve sau khi agy seal bộ riêng. [Commitment](heldout_annotation_commits/codex_seal.json) giữ 16 originals, timing và substantive drafts; [verification](TASK28_VERIFICATION.json) xác minh 172 evidence-reference occurrences, 0 lỗi hash/locator, 16 frozen files nguyên vẹn, và các khoảng đo không overlap. Tổng thời gian phiên review AI là 606,082713825 giây, gồm IO/công cụ/xử lý decoder/ngữ cảnh; không phải human active effort. Lượt #28 có **149/149 tests pass**.

[Bộ agy #27](heldout_commits/agy_heldout_seal.json) có 16 originals và 16 stopped timers, được Codex approve tại [review](PEER_REVIEW_27.md) sau khi hai bộ đều seal. Kiểm tra 149 evidence-reference occurrences không có lỗi bounds/hash. Provider interruption và một sửa serialization sau stop được giữ nguyên trong disclosure; raw interval hợp lệ không chứng nhận complete effort tạo final annotation. Tổng 1755,892010896 giây là unadjusted AI session intervals. Không sửa các originals sau đối chiếu.

## Agreement cohort frozen — Task #29

[heldout_agreement.py](heldout_agreement.py) xuất [agreement](HELDOUT_PRE_ADJUDICATION_AGREEMENT.json) và [worksheet](HELDOUT_ADJUDICATION_WORKSHEET.json) từ đúng hai commitments đã công bố. [Báo cáo](HELDOUT_AGREEMENT_REPORT.md) ghi outcome khớp 16/16 (κ=1), attribution 15/16 (κ=7/8), unmeasured evidence 13/16 (κ=49/97), và per-goal differences riêng. Run validity/cost accounting validity khớp hoàn toàn nhưng κ undefined do chỉ một category. Giữ literal unknown/unassessed, chưa chọn nhãn hòa giải hoặc đánh giá policies. Hai JSON tái lập byte-for-byte; toàn suite **164/164 tests pass**, gồm 15 tests mới. Task #29 `in_review` cho agy.
