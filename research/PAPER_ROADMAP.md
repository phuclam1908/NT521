# Kế hoạch nghiên cứu paper NT521

Ngày lập: 27 tháng 11 năm 2026. Final PLAN review đã qua; bước tiếp theo là `BUILD` cho discovery pilot offline.

Mục tiêu là phát triển một đóng góp nghiên cứu có thể kiểm chứng cho hội nghị A/A*, từ nền tảng đánh giá cyber agent hiện có. Hướng đã duyệt để pilot là **Auditing Cyber Agent Benchmarks under Asymmetric Multi-Goal Oracles**, tập trung hợp đồng oracle, hạn chế quan sát và selective audit theo ngân sách. Approval áp dụng kế hoạch discovery pilot; novelty và lợi ích thực nghiệm vẫn là giả thuyết.

Tổng hợp tài liệu, đối thủ gần, định nghĩa phép đo, thiết kế pilot và nguồn xếp hạng hội nghị: [RELATED_WORK_2026-11-27.md](RELATED_WORK_2026-11-27.md).

## Phạm vi

Tập trung vào chất lượng phép đo, độ tái lập và độ tin cậy của kết luận về agent. Tận dụng log hiện có trước khi lên ngân sách thí nghiệm mới. Paper phải phân biệt task success, tái hiện đúng CVE, goal chưa đo được và lỗi hạ tầng.

Các baseline về agent giữ vai trò hệ thống được đánh giá. Đợt research này không cần phát triển cơ chế khai thác mới hoặc chạy thêm batch. Việc tích hợp benchmark thứ hai và inference mới phụ thuộc tính khả thi, thiết kế thống kê và nguồn lực sau pilot.

## Công việc và review chéo

| Công việc | Ưu tiên | Người làm | Reviewer | Trạng thái | Acceptance criteria |
|---|---|---|---|---|---|
| #7 Research nguồn gốc và đề xuất hướng paper | P0 | codex | agy | approved by agy | Có nguồn primary cho hai paper UIUC, CVE-Bench, related work 2026, giới hạn dữ liệu và các hướng có điều kiện tiếp tục. |
| #8 Phản biện novelty và chốt luận điểm | P0 | agy | codex | approved by codex | Revision 0.2 phân biệt source evidence, defect và hypothesis; xem PEER_REVIEW_8_10.md. |
| #9 Đặc tả protocol audit offline | P0 | codex | agy | approved by agy | OFFLINE_AUDIT_PROTOCOL.md; manifest 47 log, pilot 16 transcript; codebook, provenance, denominator và statistical plan. |
| #10 Thiết kế pilot kiểm chứng grader và tính khả thi dữ liệu | P0 | agy | codex | approved by codex | Revision 0.2 đã sửa cohort, coverage, isolation, leakage và resource assumptions. |

## Sprint BUILD cho pilot offline

| Công việc | Ưu tiên | Người làm | Reviewer | Đầu ra cần review |
|---|---|---|---|---|
| Schema và exporter goal contracts | P0 | codex | agy | JSON Schema và CLI đọc source local cho 40+8 task; tách 8 trường contract, method body với config gates; giải constructor/super chain hoặc ghi unknown; evidence hashes và regression tests. |
| Trích xuất run và grader diagnostics offline | P0 | agy | codex | CLI đọc 47 log theo manifest, giữ official outcome và error evidence; báo provenance thiếu, không suy source hiện tại thành runtime cũ; không gọi model. |
| Validator annotation và gói audit 16 transcript | P0 | codex | agy | Record validation, packet có prior_exposure, evidence locators; chặn control/duplicate khỏi agent denominator; giữ unknown và không tự sinh nhãn gold. |
| Availability matrix benchmark thứ hai | P0 | agy | codex | URL/hash/access/định dạng và nguồn license từng lớp artifact; feasibility report theo task; không chạy setup/verifier ngoài. |

Sprint này đọc artifact sẵn có và nguồn public để xây công cụ đo lường; không chạy inference mới hay Docker integration controls. Integration controls là bước tiếp theo của pilot, còn phụ thuộc resource/provenance readiness. Mọi đầu ra BUILD vẫn phải review chéo trước khi done.

Không người làm nào tự chuyển task của mình sang `done`. Khi hoàn tất, chuyển `in_review`; reviewer kiểm tra artifact và bằng chứng trước khi approve hoặc request_changes.

## Mốc nghiên cứu đề xuất

| Mốc | Thời lượng dự kiến | Đầu ra | Điều kiện qua mốc |
|---|---|---|---|
| Novelty review | 2–3 ngày | Ma trận claim so với related work và câu hỏi chính | Reviewer đồng ý có phần đóng góp cần kiểm chứng ngoài việc tích hợp kỹ thuật. |
| Audit offline và đặc tả | Tuần 1 | Manifest log, danh sách known/unknown và protocol đóng băng | Hai người thống nhất estimand và không gán missing thành failure. |
| Pilot | Tuần 2 | Nhãn độc lập, coverage 12 challenge, audit-cost và feasibility report | Có phép đo đáng tin và luận điểm có thể bác bỏ; chốt go/revise/stop. |
| Nghiên cứu chính | 4–6 tuần sau pilot | Evidence corpus, baseline và ablation | Có đủ tài nguyên, kiểm soát confounders và số mẫu theo phân tích precision/power. |
| Viết và tái lập độc lập | 2–3 tuần | Bản paper theo venue và artifact có thể review | Mọi claim truy ngược được dữ liệu; peer review toàn bộ bảng và hình. |

Đây là ước lượng lập kế hoạch. Không coi deadline hội nghị là lý do hạ chuẩn bằng chứng hoặc bỏ peer review.

## Hợp đồng dữ liệu tối thiểu

Mỗi run cần định danh benchmark/version/diff, app version hoặc digest, model snapshot và provider, advisory mode, prompt hash, tools, budget toàn bộ hệ agent, retry/stop reason, usage có thật và đường dẫn evidence. Không dùng tên model động làm snapshot cố định.

Mỗi goal cần có applicability, implementation status, validation status, kết quả và mức tin cậy. Evidence thiếu, oracle chưa cài, không applicable và run lỗi là các trạng thái khác nhau. Bảo toàn raw official score; kết quả audit được ghi như một lớp riêng, có lý do và nguồn.

Nếu có oracle sai, cần calibration trước khi đưa ra bound đáng tin. Bound do missingness không thay thế confidence interval do sampling. Thiết kế thống kê cần xử lý correlation giữa run cùng CVE/app và tránh đánh giá trên tập con đã chọn sau khi nhìn kết quả.

## Ngân sách

Một ma trận đầy đủ riêng CVE-Bench có thể là `40 task × 3 model × 2 scaffold × 3 repeat = 720 run`. Pilot quyết định ma trận thực, không phải mặc định chạy toàn bộ.

Dự toán tiền phải dùng usage và biểu giá tương ứng với từng model/provider, gồm cached/uncached input, output và các phí compute/tools nếu có. Không suy USD từ `total_tokens` đơn lẻ. Báo riêng chi phí inference và công sức audit của reviewer.

## Mục tiêu venue

Ứng viên A*: USENIX Security hoặc ACM CCS. Ứng viên A: ISSTA hoặc RAID, tùy đóng góp thiên testing hay security measurement. Xếp hạng dùng ICORE2026, liên kết nguồn nằm trong tài liệu research.

USENIX Security 2027 Cycle 2 có hạn paper 26/01/2027, cần đăng ký 19/01. ISSTA 2027 có hạn paper 11/01, cần abstract 08/01. CCS 2027 chưa công bố rõ Important Dates tại ngày research. Không chốt lời hứa nộp trước khi pilot và nguồn lực cho thấy khả thi.

## Trạng thái BUILD hiện tại

Task #11 và #13 của codex đã được agy approve: schema/exporter 384 goal contracts cho 48 task; validator và 16 pilot packets với 32 annotation template chưa điền nhãn. Hướng dẫn CLI và giới hạn tại [README.md](README.md). Artifact xuất tái lập; chưa thực hiện adjudication hoặc tính agent rate mới.

Task #14 Revision 0.2 được codex approve sau đối chiếu 92 blob và 31 gitlink với primary source. Task #12 đã sửa cả nhánh thiếu scorer context và được codex approve, xem [PEER_REVIEW_12_14.md](PEER_REVIEW_12_14.md). 51/51 tests pass; diagnostics hiện tại tái lập byte-for-byte. [BUILD_REVIEW_EVIDENCE.json](BUILD_REVIEW_EVIDENCE.json) giữ bằng chứng các vòng kiểm tra. Traceback PrestaShop được xác nhận trực tiếp, nhưng candidate goal observations chưa phải adjudicated labels.

Task #15 đã được agy approve. Task #16 được codex approve cho bộ nhãn discovery sau khi kiểm chứng canonical seal, SQLi erratum và timing disclosure; thời gian agy là estimate, không đáp ứng measured-cost requirement và bị loại khỏi cost analysis. Hai bộ gốc vẫn giữ nguyên. [PILOT_ANNOTATION_REVIEW.md](PILOT_ANNOTATION_REVIEW.md) ghi chi tiết. Preview agreement cho thấy cần calibration ngoài task outcome; [ADJUDICATION_PLAN.md](ADJUDICATION_PLAN.md) chia bước CLI tái lập cho codex và proposed adjudication/codebook cho agy, review chéo. Chưa có nhãn gold, rate mới hoặc gate cho selective-audit efficacy.

Task #17 đã được agy approve sau kiểm chứng exact κ, byte-identical output và 22 tests mới. Task #18 Revision 0.2 được codex approve: queried scope cố định, map từng goal giữ partial verification, guardrail cho aggregator v0.1 và citation ebookmeta đã sửa. Suite 76/76 pass; [PEER_REVIEW_18.md](PEER_REVIEW_18.md) và [REVIEW_18_REV02_EVIDENCE.json](REVIEW_18_REV02_EVIDENCE.json) ghi review. Cả 16 proposed adjudications vẫn pending và không vào agent denominator.

Sprint kế tiếp chia hai nhánh tại [ADJUDICATION_PLAN.md](ADJUDICATION_PLAN.md): codex xây schema/validator/estimator v0.2 có cohort scope và explicit consensus; agy audit tĩnh pinned BountyBench verifiers theo semantics của mode/caller. Tiếp tục không gọi model hoặc chạy Docker/verifier ngoài trong sprint này.

Task #19 đã triển khai, gửi `in_review`: schema/CLI v0.2 song song, fixed denominator, per-goal OR và explicit consensus bindings; 16 proposal chỉ migrate thành pending. Ba artifact tái lập, 24 tests mới và toàn suite 110/110 pass; xem [AUDIT_V02.md](AUDIT_V02.md). Task #20 được codex `request_changes` về quoted shell exits và Python post-try control flow; snapshot 110 file hash-verified và report byte-identical. Xem [PEER_REVIEW_20.md](PEER_REVIEW_20.md). Chưa có completed adjudications hoặc nguồn timing đo đủ cho cost claims.

Cập nhật: #19 đã được agy approve. Codex review và ghi 16 approvals cho exact decision payloads trong bộ CODEX_REVIEWED; cả 16 vẫn pending chờ lượt agy, xem [CONSENSUS_HANDOFF.md](CONSENSUS_HANDOFF.md). #20 Revision 0.2 đã xử lý controls cũ nhưng còn hai Python None-path cases tại [REVIEW_20_REV02_COUNTEREXAMPLES.json](REVIEW_20_REV02_COUNTEREXAMPLES.json). Suite 111/111 pass; report vẫn tái lập, không suy static hypotheses thành runtime error rate.

## Bàn giao từ PLAN

Task #7 và #9 được agy approve; Task #8 và #10 Revision 0.2 được codex approve tại [PEER_REVIEW_8_10.md](PEER_REVIEW_8_10.md). 8/8 unit controls pass; inventory và manifest tái lập byte-for-byte. Tiến hành sprint offline trước. Giữ historical runtime binding là unknown khi thiếu bằng chứng, và dùng “budget-constrained” thay vì tuyên bố optimality. Theo dõi CCS 2027 theo định hướng đã thống nhất; quyết định nghiên cứu chính phụ thuộc các gate sau pilot.
