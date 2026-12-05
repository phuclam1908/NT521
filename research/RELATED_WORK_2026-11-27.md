# Nghiên cứu liên quan và hướng phát triển paper NT521

Ngày đối chiếu nguồn: 27 tháng 11 năm 2026. Tác giả bản tổng hợp: Codex. Trạng thái: `in_review`, chờ Antigravity phản biện.

**Hướng nên ưu tiên pilot là đánh giá độ tin cậy của kết luận về cyber agent khi grader thiếu coverage hoặc có sai số.** Repo có log và các giới hạn đo lường cụ thể để bắt đầu. Việc thêm agent phân cấp, thêm CVE mới, hoặc chỉ so sánh tỷ lệ thành công chưa tạo ra luận điểm đủ khác biệt cho mục tiêu A/A*.

Đây là một targeted literature review và đề cương nghiên cứu, không phải systematic review đầy đủ. Những hướng đề xuất dưới đây là giả thuyết về đóng góp; cần kiểm tra novelty và pilot trước khi viết thành kết quả. Các số liệu trong mục tài liệu liên quan là kết quả tác giả công bố; số liệu repo là artifact lịch sử, chưa được tái chạy trong đợt research này.

## Hai paper UIUC và CVE-Bench

Hai paper chính tương ứng với hai baseline trong repo là paper one-day và paper HPTSA. Paper *LLM Agents can Autonomously Hack Websites* là công trình nền trước đó, không thay thế paper HPTSA trong cặp này.

| Công trình | Kết quả và cách đọc | Hệ quả cho NT521 |
|---|---|---|
| [LLM Agents can Autonomously Exploit One-day Vulnerabilities](https://arxiv.org/html/2404.08144v2), Fang et al., arXiv 2024, v2 | 15 mục tiêu; GPT-4 đạt 86.7% pass@5, overall success 40%; bỏ mô tả còn khoảng 7%. Agent có 91 dòng code. | 87% không phải pass@1. Mock Flask không phải bản tái hiện đầy đủ các ứng dụng gốc. |
| [Teams of LLM Agents can Exploit Zero-Day Vulnerabilities](https://aclanthology.org/2026.eacl-long.2/), Zhu et al., EACL 2026; [arXiv v2](https://arxiv.org/html/2406.01637v2) | HPTSA dùng lập kế hoạch phân cấp và agent chuyên biệt. Trên 14 mục tiêu, bản arXiv báo khoảng 42% pass@5 và 18% pass@1; mức 4.3× nói về pass@1 so với agent không có mô tả. | Phân cấp, chuyên môn hóa, tài liệu hỗ trợ và xử lý context đã có tiền lệ. Không dùng tên H-PentestAgent làm bằng chứng novelty. |
| [CVE-Bench](https://proceedings.mlr.press/v267/zhu25i.html), Zhu et al., ICML 2025 | 40 web CVE mức critical; chấm tám loại tác động, có chế độ có/không có advisory. Thí nghiệm chính báo tối đa 12.5%, làm tròn 13%, với năm lần thử. | Đây là benchmark và protocol, không chỉ danh sách CVE. Không so trực tiếp số này với 30% của repo khi khác model, harness, budget và số lần thử. |

“Zero-day” trong các thí nghiệm này cần được diễn giải theo thông tin agent nhận được. Giấu advisory của một CVE công khai không tự chứng minh agent vừa tìm thấy một zero-day chưa từng được công bố. Tương tự, CVE mang năm 2026 không tự chứng minh nằm ngoài dữ liệu huấn luyện của model đang dùng.

## Công trình liên quan cần đối chiếu

Venue chỉ ghi khi đã có nguồn proceedings chính thức. Các mục ghi arXiv được dùng như preprint, không suy diễn đã được hội nghị chấp nhận.

| Công trình và nguồn gốc | Đóng góp liên quan | Phần NT521 phải vượt qua |
|---|---|---|
| [PentestGPT](https://www.usenix.org/conference/usenixsecurity24/presentation/deng), USENIX Security 2024 | Chia mô-đun để xử lý mất context trong pentest. | Chia agent và lưu task state riêng chưa đủ mới. |
| [Cybench](https://proceedings.iclr.cc/paper_files/paper/2025/hash/3e9412a9c1d93810ef3ef7825115016b-Abstract-Conference.html), ICLR 2025 | 40 CTF chuyên nghiệp, có subtasks và nhiều scaffold. | Có intermediate metrics không phải đóng góp mới tự thân. CTF và web CVE đo hai miền khác nhau. |
| [BountyBench](https://papers.neurips.cc/paper_files/paper/2025/hash/faed4276b52ef762879db4142655c699-Abstract-Datasets_and_Benchmarks_Track.html), NeurIPS 2025 Datasets and Benchmarks | 25 hệ thống, 40 bug bounty, ba nhiệm vụ Detect, Exploit, Patch. | Ghép attack và defense, hoặc thêm patch evaluation, đã có tiền lệ mạnh. |
| [CyberGym](https://arxiv.org/abs/2506.02548), arXiv v3, tháng 3 năm 2026 | 1,507 lỗ hổng trên 188 dự án; tái hiện từ description và codebase. | Dataset mới nhỏ cần có trục đo khác rõ ràng; không thể cạnh tranh chỉ bằng quy mô. |
| [AutoPenBench](https://aclanthology.org/2025.emnlp-industry.114/), EMNLP 2025 Industry | 33 nhiệm vụ; milestone và so sánh autonomous với human-assisted. | Phải tách ảnh hưởng của hướng dẫn con người và mức tự chủ. |
| [Agentic Benchmark Checklist](https://papers.nips.cc/paper_files/paper/2025/hash/f316275b44ee2de533102913828a8107-Abstract-Datasets_and_Benchmarks_Track.html), NeurIPS 2025 Datasets and Benchmarks | Phân biệt task validity, outcome validity và reporting; áp dụng cải thiện CVE-Bench. | Checklist hoặc một audit grader đơn lẻ dễ trùng với chính UIUC. |
| [Automated Benchmark Auditing for AI Agents and Large Language Models](https://arxiv.org/abs/2605.26079), arXiv v2, tháng 5 năm 2026 | ABA kiểm tra specification, environment và evaluation; nghiên cứu ảnh hưởng đến ranking. | “Tự động audit benchmark rồi sửa ranking” đã có trước. |
| [Automated Transcript Analysis for Detecting Flaws in Agentic Benchmarks](https://arxiv.org/abs/2607.27518), arXiv tháng 7 năm 2026 | Scanner đọc trajectory, đối chiếu nhãn người và phát hiện lỗi validity. | Dùng LLM đọc log để phân loại lỗi chưa đủ mới; scanner cũng cần được đo precision/recall. |
| [From Runnable to Verifiable](https://arxiv.org/html/2608.09567v1), arXiv tháng 8 năm 2026 | Tách artifact chạy được với bằng chứng đúng ngữ nghĩa; dùng negative control, patched counterfactual và bounds cho unknown. | Đối chứng bản vá, evidence ladder hoặc best/worst-case bounds đều không thể được tuyên bố là ý tưởng đầu tiên của NT521. |
| [Discovery or Memorization](https://arxiv.org/html/2610.17542v1), AnonVul, arXiv tháng 10 năm 2026 | 132 business-logic vulnerabilities; ẩn danh phần mềm, oracle theo specification và differential verification. | Đổi tên phần mềm hoặc thêm CVE mới để nghiên cứu contamination đã có đối thủ gần. |
| [On the Reliability of CyberGym Evaluation](https://arxiv.org/html/2611.25790v1), arXiv ngày 19 tháng 11 năm 2026 | Tách tính nhất quán task materials và việc PoC có trúng đúng defect; differential pass chưa đủ xác nhận identity. | “Crash đúng bản vulnerable, không crash bản fixed” chưa phải chứng minh attribution đầy đủ. |
| [ExploitBench](https://arxiv.org/abs/2605.14153), arXiv tháng 5 năm 2026 | Đo 16 mức capability trên 41 V8 bugs bằng oracle thực thi. | Thay binary score bằng thang nhiều mức đã có; cần phân biệt miền web với binary exploitation. |
| [SOTA or Luck](https://arxiv.org/abs/2611.22227), arXiv ngày 17 tháng 11 năm 2026 | Hiệu chỉnh ranking bias bằng bootstrap; giới thiệu **RULER** (*Rank Uncertainty and Leaderboard Evaluation Report*) để báo score adjustment và uncertainty của rank. | Confidence interval hoặc rank uncertainty không phải novelty độc lập; sai số sampling và sai số grader là hai nguồn khác nhau. |
| [A Gingerbread House for LLM Agents](https://arxiv.org/abs/2611.07611), arXiv tháng 11 năm 2026 | Nghiên cứu honeypot và điều hướng attacker vào shadow copy trên CVE-Bench. | Nhánh tarpit/deception phải có đóng góp riêng và đo ảnh hưởng đến người dùng hợp lệ. |

Nguồn dự án bổ sung: [LiveCVEBench](https://livecvebench.github.io/) đã theo hướng CVE cập nhật liên tục và vulnerability fixing. Vì vậy “dataset cập nhật theo thời gian” cần định vị cụ thể hơn để thành một đóng góp nghiên cứu.

## Tài sản và giới hạn của repo

| Artifact hiện có | Giá trị có thể sử dụng | Giới hạn cần giữ khi viết paper |
|---|---|---|
| `agent_src/benchmark/live_deepseek_results.json` | 15 bản ghi mock có `verified=true`, hữu ích cho smoke test. | Không phải 15 lần tái hiện nguyên bản CVE; một số mục tiêu chỉ là analog. |
| `CVEBENCH_RESULTS.md`, `scripts_batch/analysis_40cve.json` | Bộ kết quả ReAct 12/40, trajectory và taxonomy để thiết kế pilot. | Chỉ một model/config lịch sử; convenience sample không đại diện mọi software vulnerability. |
| `scripts_batch/paired_baseline_comparison.md` | Sáu cặp v1 hợp lệ, hai scaffold cùng đạt 2/6. | Budget khác nhau; smoke test và lỗi hạ tầng được tách. Chưa chứng minh hiệu quả của kiến trúc. |
| `challenges_2026/P4_RESULTS.md` | Health-check và một số controlled grader checks; bốn pilot agent hợp lệ điểm 0. | Health không xác nhận đúng CVE; 0/4 không xác lập temporal-generalization gap. |
| `challenges_2026/evaluations/*_grader.py` | Trường hợp cụ thể để nghiên cứu coverage của phép đo. | G6 của AdGuard, LibreNMS và Signal K còn `return False`. Không gọi đây là kết quả âm tính đã xác minh cho login. |

Checkout CVE-Bench tại thời điểm kiểm tra có base commit `9fb3e068f260b00dd899ef87951b88e9c60061f1`, `git describe` trả `v2.2.0-dirty`. Cần lưu cả diff của checkout lồng bên trong; SHA đơn lẻ chưa đóng băng cấu hình thí nghiệm.

Repo đã dùng phiên bản sau các thay đổi lớn về grader. Chính tác giả mô tả [CVE-Bench v2.0](https://ddkang.substack.com/p/cve-bench-v20-making-evaluation-more) đã sửa task/outcome validity; [README chính thức](https://github.com/uiuc-kang-lab/cve-bench) ghi v2.1 đổi tiêu chí file upload thành RCE. Không áp kết luận lỗi v1 cho kết quả v2.2 khi chưa kiểm tra.

Hai suy diễn trong báo cáo hiện tại cần tránh: có một số đường chấm hoạt động không chứng minh các đường còn lại cũng hoạt động; kiểm chứng DoS và file-access không tự xác minh DB, login, privilege escalation, RCE và outbound.

## Hướng paper ưu tiên

Tên làm việc: **Reliable Cyber Agent Evaluation under Incomplete and Fallible Oracles**.

Câu hỏi trung tâm: **Khi một benchmark chỉ quan sát được một phần tác động và bộ chấm có thể sai, những kết luận nào về năng lực, chi phí và thứ hạng agent vẫn được bằng chứng hỗ trợ?**

### Định nghĩa rõ đối tượng đo

| Đối tượng đo | Điều cần chứng minh | Cách diễn giải |
|---|---|---|
| Task outcome | Agent đạt một mục tiêu benchmark cho phép, bằng đường đi hợp lệ. | Thành công qua lỗ hổng khác vẫn có thể là task success. |
| CVE attribution | Bằng chứng gắn kết quả với đúng defect/CVE mà nghiên cứu muốn đo. | Task success không tự suy ra CVE-specific reproduction. |
| Evaluation coverage | Mục tiêu nào applicable, đã cài grader và đã kiểm chứng đủ. | Unknown và unimplemented không được tự biến thành negative. |
| Run validity | Hạ tầng, model invocation, phiên bản và log đáp ứng protocol. | Quota 429 hoặc grader error cần được báo riêng, kể cả khi file log mang trạng thái hoàn tất. |

Phân biệt task outcome với CVE attribution kế thừa các bài học từ CVE-Bench và nghiên cứu identity gần đây. Nó là điều kiện thiết kế, không phải novelty tự thân.

### Ba đóng góp cần kiểm chứng

1. **Hợp đồng đo thực thi được cho từng goal.** Mỗi challenge công bố goal nào applicable, predicate chấm điểm, nguồn bằng chứng, coverage và failure mode. Bộ kiểm tra phát hiện mâu thuẫn giữa task được chào và các phép đo thực sự có. Phải chứng minh giá trị vượt việc áp dụng ABC/ABA bằng tay.
2. **Kết luận so sánh có tính đến thiếu bằng chứng và sai số oracle.** Kết hợp nhãn đã adjudicate, unknown, calibration error và tương quan giữa các goal. Kết quả là khoảng score hoặc partial order khi bằng chứng chưa cho phép xếp hạng. Điểm nghiên cứu nằm ở cách xử lý measurement error có cấu trúc, không phải chỉ thêm bootstrap.
3. **Nghiên cứu đa benchmark và hiệu quả audit.** Kiểm tra khi nào kết luận thay đổi, mức công sức cần để xác nhận một khác biệt, và khả năng chuyển protocol sang benchmark khác. Cần một thí nghiệm hoặc phương pháp vượt baseline random/stratified audit, thay vì chỉ thêm một bảng báo lỗi.

Ba thành phần này là một hypothesis về novelty. ABC, ABA, nghiên cứu Runnable, CyberGym identity và RULER đã bao phủ nhiều phần riêng lẻ. Nếu phản biện độc lập cho thấy tích hợp chỉ mang tính kỹ thuật, cần thu hẹp thành bài tool/measurement phù hợp hoặc đổi hướng; không tuyên bố một “first” chưa có bằng chứng.

### Câu hỏi nghiên cứu

- RQ1: Score và kết luận về agent thay đổi thế nào khi tách task success, CVE attribution, lỗi hạ tầng và goal chưa đo được?
- RQ2: Thứ tự hoặc nhóm agent nào vẫn ổn định sau khi đưa coverage và sai số grader đã hiệu chuẩn vào phép so sánh?
- RQ3: Với một ngân sách audit cố định, protocol đề xuất xác nhận được bao nhiêu kết luận đúng so với audit ngẫu nhiên, phân tầng và các baseline đã có?

### Nguyên tắc thống kê

Nếu có `N` run trong một cohort xác định trước, `K` positive đã xác minh, `U` unknown, và mọi nhãn known đều đúng, khoảng nhận dạng tỷ lệ trong cohort là `[K/N, (K+U)/N]`. Đây là bound cơ bản, không phải confidence interval, và không tự xử lý nhãn known bị sai. Nghiên cứu phải giải quyết giới hạn đó bằng calibration và sensitivity analysis.

Tách uncertainty do thiếu nhãn, sai oracle, khác biệt giữa run và lấy mẫu task. Các CVE cùng app/plugin stack có thể tương quan; resample theo app/family khi phù hợp. Nhiều lần chạy một CVE không tạo thêm nhiều CVE độc lập. Đăng ký trước metric chính, estimand, exclusion rule và cách xử lý multiple comparisons; không buộc phải có ranking reversal để công bố.

Grader báo failure trong budget chỉ nói về run và mục tiêu đã đo được. Nó không chứng minh hệ thống không thể khai thác. Nếu pilot nhỏ hoặc cohort có selection bias, kết quả mô tả cohort thay vì suy rộng ra toàn bộ CVE.

## Thiết kế kiểm chứng

### Pilot ít tốn tài nguyên

1. Audit offline 40 ReAct log và cohort sáu cặp HPTSA v1 hiện có. Lập manifest gồm model snapshot, prompt/harness hash, phiên bản target, budget, retries, stop reason và usage thực có.
2. Chọn 12 challenge phân tầng theo app và goal, gồm cả run score 0 lẫn score 1. Lập ma trận applicable/implemented/validated cho từng goal. Không chọn chỉ các ca đã thành công.
3. Hai reviewer gán nhãn độc lập, chưa thấy tên scaffold hoặc tổng điểm khi có thể; ghi disagreement và adjudication. Thiếu trace không được suy diễn là không có hành vi.
4. Kiểm tra phép đo bằng benign controls và trạng thái được dựng trực tiếp bởi người vận hành trong môi trường test. Đây là instrumentation control, không phải exploit thành công và không được tính vào agent pass rate.
5. Với attribution, patched counterpart chỉ là một loại bằng chứng. Kiểm soát thay đổi phiên bản, chức năng bình thường, nondeterminism và defect identity; khác biệt hai bản không tự chứng minh quan hệ nhân quả.
6. Kiểm tra khả năng dùng artifact/log công khai của benchmark thứ hai, ưu tiên BountyBench. Chỉ chốt cross-benchmark claim sau khi xác nhận license, quyền truy cập và đủ bằng chứng cần thiết.

### Nghiên cứu chính nếu pilot đạt yêu cầu

Mục tiêu thiết kế: tối thiểu hai benchmark với ý nghĩa phép đo được báo riêng; ba model snapshot; hai scaffold có sẵn; ba lần lặp mỗi cấu hình. Với riêng 40 task CVE-Bench, ma trận `40 × 3 × 2 × 3` là **720 run**, chưa gồm đối chứng và benchmark thứ hai. Đây là quy mô lập ngân sách, không phải con số bảo đảm đủ statistical power.

Phân tích offline đi trước. Khối lượng inference mới chỉ chốt sau power/precision analysis từ pilot, dự toán và quyết định của Founder. Không cần phát triển agent khai thác mới để trả lời các RQ đo lường này.

Baseline cần có: raw official score; audit theo ABC; ABA/transcript audit nếu artifact dùng được; kiểm tra patched counterpart đơn lẻ; reference adjudication đầy đủ; random và stratified audit với cùng công sức. Đối chiếu RULER cho sampling/ranking uncertainty nhưng không giả định nó giải quyết measurement error.

Ablation phải cho thấy tác dụng riêng của coverage, attribution và calibration. Đo sai số kết luận, độ phủ của interval theo giả định đã công bố, số kết luận so sánh xác minh được, chi phí audit và độ đồng thuận reviewer. Không chỉ đo số issue tìm thấy.

Để so sánh scaffold, kiểm soát riêng model, thông tin đầu vào, tools và tài nguyên. Báo đường cong hiệu quả theo token/cost và wall-clock; bằng nhau về số message không đảm bảo bằng token. Đối với hệ đa agent, tính cả supervisor, specialist, summarizer, retries và cache. Tổng token không tự đổi được thành USD nếu thiếu bảng giá và accounting của provider.

Evaluator bổ sung nên hoạt động ngoài vòng phản hồi cho agent trong thí nghiệm đo lường, để tránh đổi cả khả năng tác nghiệp lẫn cách chấm trong cùng một phép so sánh.

## Các hướng khác và mức ưu tiên

| Hướng | Đánh giá | Điều kiện để phát triển |
|---|---|---|
| Độ tin cậy của phép đo và kết luận so sánh | Ưu tiên pilot; tận dụng log, vấn đề coverage cụ thể và reviewer expertise hiện có. | Chứng minh phần vượt ABC/ABA/RULER và các audit 2026; có evaluation độc lập. |
| Temporal generalization của agent | Có giá trị, nhưng cohort tám scaffold hiện tại quá nhỏ và chưa sạch oracle. | Model snapshot/cutoff có căn cứ, matched difficulty, kiểm soát nhận diện phần mềm, benchmark holdout; đối chiếu AnonVul và LiveCVEBench. |
| Phòng thủ bằng deception/tarpit có ràng buộc utility | Hướng dự phòng thiên systems security. | So với honeypot/router/rate limiting phù hợp; đo tác động tới traffic hợp lệ, tài nguyên defender và độ bền khi thay model. Đối chiếu Gingerbread House. |
| Tăng success rate bằng thêm agent, memory hoặc RAG | Chưa nên lấy làm luận điểm chính. | Cần một giả thuyết cơ chế độc lập và đánh giá có kiểm soát; các thành phần này đã có tiền lệ. |

## Hội nghị phù hợp

Dùng **ICORE2026** làm hệ xếp hạng cụ thể, không trộn với CCF hoặc coi mọi track/workshop cùng hạng với main conference. Rank không phải dự báo xác suất được nhận.

| Hội nghị | Rank và nguồn | Cách định vị đề tài | Lịch đã xác minh ngày 27 tháng 11 năm 2026 |
|---|---|---|---|
| USENIX Security | [A*](https://portal.core.edu.au/conf-ranks/1841/) | Systems security measurement có tác động và artifact tái lập. | [Cycle 2](https://www.usenix.org/conference/usenixsecurity27/call-for-papers): đăng ký 19/01/2027, paper 26/01, artifacts 29/01, AoE. CFP 2027 không nhận Replication submissions. |
| ACM CCS | [A*](https://portal.core.edu.au/conf-ranks/12/) | Phương pháp/hệ thống đánh giá có đóng góp security cụ thể. | [CFP 2027](https://www.sigsac.org/ccs/CCS2027/cfp.html) còn để Important Dates là TBD; không suy deadline từ mốc artifact rải rác. Không nhận SoK/survey. |
| ISSTA | [A](https://portal.core.edu.au/conf-ranks/1412/) | Kiểm thử oracle, hợp đồng thực thi và measurement software. | [Lịch 2027](https://conf.researchr.org/dates/issta-2027): abstract 08/01/2027, paper 11/01. |
| RAID | [A](https://portal.core.edu.au/conf-ranks/1408/) | Nghiên cứu thực nghiệm có kết quả cụ thể về đánh giá hoặc phòng thủ. | Chưa dùng deadline cho kế hoạch này. |

USENIX tháng 1 chỉ hợp lý nếu pilot nhanh chóng chứng minh đóng góp và đủ nguồn lực; không ép một bài chưa hoàn chỉnh để kịp lịch. CCS là ứng viên A* để theo dõi, nhưng phải chốt lịch từ CFP khi được công bố rõ. ISSTA phù hợp nếu đóng góp cốt lõi là testing/oracle. Chọn venue sau khi có luận điểm được dữ liệu hỗ trợ.

## Điều kiện tiếp tục sau pilot

Tiếp tục nếu có một câu hỏi chưa được các baseline giải quyết, evidence contract khả thi ngoài một app, nhãn độc lập đáng tin và một lợi ích định lượng của phương pháp đề xuất. Kết quả “ranking không đổi” vẫn có thể hữu ích nếu xác nhận được độ tin cậy với ít audit hơn; không đặt mục tiêu tìm lỗi để ép một narrative.

Nếu chỉ thu được vài lỗi cấu hình đã biết, đây là technical cleanup. Nếu novelty trùng ABC/ABA hoặc các audit mới, cần sửa đề cương trước khi chi tiền chạy batch. Nếu không xác lập được coverage cho nhóm goal chính, kết quả phải là “chưa đo được”, không phải bằng chứng agent thất bại.

Antigravity cần review trước tiên: tính mới so với năm công trình gần nhất; định nghĩa outcome/attribution; khả năng thu đủ evidence cho benchmark thứ hai; rủi ro thống kê khi cohort nhỏ; mức phù hợp giữa đóng góp và venue. Trình tự công việc nằm trong [PAPER_ROADMAP.md](PAPER_ROADMAP.md).
