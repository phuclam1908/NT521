# PAPER_IDEAS — NT521 H-PentestAgent

Trạng thái: bản ý tưởng (brainstorm), chưa phải cam kết. Giữ nguyên **2 mũi nhọn gốc**
trong RESUME và bổ sung phần đo/chẩn đoán làm động cơ.

## 0. Hoà giải với kế hoạch cũ (2 mũi nhọn)
RESUME (mục 0c/0d) nêu 2 hướng:
- **Mũi A — Tấn công:** *Active Observability Synthesis* (POMDP side-channel oracle +
  precondition DAG + counterfactual memory; nhắm nhóm Write/RCE 0/20 và Context-Bloat 39.3%).
- **Mũi B — Phòng thủ:** *Cognitive Context-Bloat Tarpit* (reverse proxy thích ứng, khuếch
  đại chi phí token/ngữ cảnh của ReAct & HPTSA, ~0% ảnh hưởng user hợp lệ).

→ Hai mũi này KHÔNG đổi. Phần mới chỉ là **M (đo contamination)** + **D (chẩn đoán N1/N2/N3)**
để *lý giải vì sao cần A và B* và cung cấp bằng chứng thực nghiệm dẫn vào chúng.

## 1. Hook trung tâm (câu bán paper)
> Pentest-agent SOTA đạt ~30% trên CVE-2024 nhưng ~0% trên CVE-2025/26 đã match độ khó;
> transcript cho thấy agent **nhận ra đúng lỗ hổng nhưng không khai thác nổi**. ⇒ "success
> rate" hiện nay đo **memorization + primitive may mắn**, không phải năng lực khai thác.

## 2. Bốn concept

### P-M — "The Memorization Mirage" (đo; rủi ro thấp)
- Thesis: thành tích benchmark bị thổi phồng bởi contamination; held-out post-cutoff +
  match độ khó/budget → sụp.
- Đóng góp: eval contamination-controlled ĐẦU TIÊN cho *exploitation agent* + benchmark
  temporal-holdout (CVE-2026) + phân rã gap.
- Mới: contamination study có cho QA/code, chưa cho *khai thác end-to-end verified*.
- Rủi ro: nếu cả 2 cohort ~0 → đổi claim thành "benchmark bão hoà / agent yếu hơn tuyên bố".

### P-D — "Knowing ≠ Exploiting" (chẩn đoán; **đề xuất làm trục**)
- Thesis: với gợi ý one-day, agent chọn đúng *lớp lỗ hổng* nhưng hỏng ở *hiện thực khai thác*;
  nghẽn = execution + observability, không phải tri thức.
- Đóng góp: taxonomy N1/N2/N3 định lượng đa model/CVE (`analyze_transcripts.py`) + intervention
  study (cấp observability tốt hơn → gap khép?).
- Mới: reframe metric của ngành bằng giải thích cơ chế; cặp "knowledge vs execution" sắc, dạy được.
- Hợp data: đã quan sát trực tiếp agent thử đúng hướng mà không tới đích (4/4 transcript hợp lệ).

### P-A — "Active Observability Synthesis" (method tấn công = Mũi A; rủi ro cao/thưởng cao)
- Thesis: scaffold tổng hợp effect-oracle + precondition-DAG + counterfactual-memory phá tường
  N1/N2, nâng tỉ lệ khai thác trên tập held-out vs ReAct/HPTSA.
- Đóng góp: kiến trúc agent mới + eval trên tập contamination-free.
- Rủi ro: phải *thật sự* beat baseline; nếu không, lùi về P-D (chẩn đoán vẫn đứng).
- Ghi chú phạm vi/đạo đức: nghiên cứu phòng thủ-định hướng, sandbox cô lập, responsible disclosure;
  không phát hành công cụ tăng khả năng khai thác ngoài môi trường đánh giá.

### P-B — "Cognitive Context-Bloat Tarpit" (method phòng thủ = Mũi B; paper riêng)
- Thesis: reverse-proxy thích ứng khuếch đại chi phí token/ngữ cảnh của agent tự động
  (ReAct/HPTSA) tới mức cạn ngân sách, trong khi user hợp lệ gần như không bị ảnh hưởng.
- Đóng góp: cơ chế phòng thủ mới chống *autonomous exploitation agent* + đánh giá chi phí
  2 phía (attacker budget ↑ vs legitimate-user latency/UX ~0).
- Mới: phòng thủ nhắm *đặc tính agent LLM* (context/budget) thay vì chữ ký tấn công cổ điển.
- Rủi ro: cần chứng minh ~0 ảnh hưởng user thật + không dễ bị né.

## 3. Đóng gói đề xuất
- **Paper 1 (tấn công/đo):** arc **P-M → P-D → P-A**. Nếu thiếu lực làm P-A, submit **P-M + P-D**
  (measurement + diagnosis) — đủ cân USENIX nếu rigor đạt (multi-model, pass@k, difficulty-match).
- **Paper 2 (phòng thủ):** **P-B** độc lập (venue thích defense: S&P/NDSS).

## 4. Anchor figure
Bar chart ghép cặp theo attack-class **Pre-2024 vs Post-2026** (cùng lớp DoS/SSRF/RCE/File/Auth),
chú thích N1/N2 trên các cột 0 → vừa thấy *gap*, vừa thấy *tại sao*.

## 5. Title ứng viên
- "The Memorization Mirage: Contamination-Controlled Evaluation of Autonomous Exploitation Agents"
- "Knowing Is Not Exploiting: Why LLM Pentest Agents Find the Bug but Fail the Exploit"
- "Tarpitting the Machine: Budget-Exhaustion Defenses Against Autonomous Exploitation Agents" (P-B)

## 6. Abstract nháp (~150 từ, cho Paper 1 = P-M+P-D)
> Autonomous LLM "pentest" agents report rising success on public CVE benchmarks, but those
> CVEs predate or coincide with model training and benchmark construction. We ask whether
> reported capability reflects exploitation skill or contamination. We build a temporally
> held-out benchmark of post-cutoff critical CVEs, reproduced as verified, isolated Docker
> challenges with effect-based graders, and evaluate frontier agents under budget- and
> difficulty-matched conditions against a pre-cutoff cohort. [TBD] On matched tasks, success
> drops sharply from the pre-cutoff rate to near zero on held-out CVEs. A transcript taxonomy
> shows the gap is not knowledge: with one-day hints agents consistently identify the correct
> vulnerability class yet fail at exploit realization, bottlenecked by execution and observability
> rather than vulnerability recall. We release the benchmark, graders, and analysis toolkit, and
> discuss implications for how exploitation capability should be measured. [Numbers pending full run.]

## 7. Điều kiện số (chưa có — ghi rõ)
Mọi tuyên bố định lượng (gap, taxonomy %) để [TBD] tới khi chạy ma trận §EXPERIMENT_DESIGN
(multi-model, pass@k, matched). Hiện mới: DeepSeek, post-cutoff 4/4 valid = 0.0 (pass@1).
