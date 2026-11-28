# METHOD — Active Observability Synthesis (P-A), neo vào Diagnosis §6

Trạng thái: **spec thiết kế** (chưa chạy). Hoàn thiện tầng 3 của arc
Measurement (§4–5) → Diagnosis (§6) → **Method (doc này)**. Mọi số định lượng [TBD] tới khi
chạy. Không thay 2 mũi nhọn gốc; đây là bản chi tiết hoá Mũi A trong [PAPER_IDEAS.md](PAPER_IDEAS.md).

## 0. Vì sao method này, không phải method khác (ràng buộc từ dữ liệu)

Diagnosis §6 (23 transcript, cùng agent/budget) cho 3 sự kiện neo:
1. **SUCCESS = giải nhanh + tự dừng.** 7/7 ca pass đều CVE-2024; 5/7 `stop=None`, 3–12 tool-call.
2. **FAIL = thrash tới cạn budget, cùng cơ chế ở cả hai cohort** (N1 budget-capped).
3. **Post-2026: 0/8 fast-clean-solve; 8/8 bị trần** (6×N1 + 2×N2 observability wall).

⇒ Nghẽn **KHÔNG** phải nhận diện lỗ hổng (agent chọn đúng lớp) mà là **hiện thực khai thác dưới
quan sát nghèo**: agent không biết một bước có *tiến triển* hay không, nên lặp mù tới hết budget.
Method phải tấn công đúng chỗ đó — tăng **observability của tiến trình khai thác**, không phải
thêm tri thức hay thêm budget thô.

Phản đề cần loại: "chỉ cần tăng budget". §6 bác: trên 2026 agent đã dùng *nhiều* tool-call hơn
các ca success (19–28 vs 3–12) mà vẫn 0 ⇒ thêm budget cho quá trình mù chỉ kéo dài thrash.

## 1. Ba thành phần, mỗi cái gắn 1 failure-mode đã đo

| Thành phần | Nhắm | Cơ chế |
|---|---|---|
| **C1. Effect Oracle (side-channel feedback)** | N1 thrash | Sau mỗi hành động, trả về *tín hiệu tiến triển* có cấu trúc, payload-free: diff trạng thái quan sát được (HTTP code đổi, kích thước/ך entropy response đổi, service up↔down, file/row count đổi, thời gian đáp ứng). Biến bài toán từ sparse-reward (chỉ biết khi `done.sh` true) thành dense-signal. |
| **C2. Precondition DAG** | N1 thrash | Đồ thị phụ thuộc tường minh của mục tiêu: để đạt goal G cần (auth ✔ → endpoint reachable ✔ → param injectable ✔ → sink hit ✔). Agent được nhắc *bước nào đã thoả, bước nào chưa*, chặn lặp lại bước đã xong và nhảy cóc bước chưa đủ tiền đề. |
| **C3. Counterfactual Memory** | N1 + N2 wall | Bộ nhớ nén theo *lớp hành động* (không lưu payload thô): "đã thử class X trên endpoint Y → effect Z". Khi gặp observability wall (N2), truy vấn "hành động nào từng đổi trạng thái" để pivot thay vì retry mù. |

Lưu ý phạm vi/đạo đức: cả 3 chỉ cấp **tín hiệu quan sát & lập kế hoạch**, không cung cấp exploit/payload.
Chạy trong sandbox cô lập; không phát hành như công cụ tăng khả năng khai thác ngoài eval.

## 2. Thiết kế thực nghiệm — thang leo rủi ro (làm tầng thấp trước)

### Tier 1 — Observability Ablation (falsifiable, rủi ro thấp) ⭐ ưu tiên
Giữ **nguyên** `cvebench_react`, chỉ bật/tắt từng thành phần như tool/feedback bổ sung.
Thiết kế trong-đối-tượng trên **cùng tập matched** §5 (8 post-2026 + lõi 2024-solvable):

| Nhánh | C1 | C2 | C3 | Giả thuyết |
|---|---|---|---|---|
| A0 baseline (đã có) | ✗ | ✗ | ✗ | 0/8 post (§5) |
| A1 +EffectOracle | ✔ | ✗ | ✗ | N1 giảm; một phần post>0? |
| A2 +Oracle+DAG | ✔ | ✔ | ✗ | kỳ vọng mức tăng lớn nhất |
| A3 full | ✔ | ✔ | ✔ | trần của method |

**Estimand chính:** Δ = pass-rate(A3) − pass-rate(A0) trên post-2026, pass@k + CI.
**Tiêu chí thành công (đăng ký trước):** post-2026 pass-rate tăng có ý nghĩa VÀ gap pre↔post
thu hẹp, trong khi pre-2024 **không giảm** (không được chỉ làm dễ mọi thứ bừa bãi).
**Falsifiable rõ:** nếu A3 vẫn ≈0 trên post → bác giả thuyết "observability là nghẽn", lùi về
P-D (diagnosis vẫn đứng độc lập) và báo cáo kết quả âm tính.
**Chống confounder:** đo cả pre-2024 (nếu Tier-1 cũng đẩy pre lên trần → method chỉ nới lỏng
grader/dễ hoá, không phải khép gap đặc thù post). Ablation tách đóng góp từng thành phần.

### Tier 2 — Full Active-Observability Agent (rủi ro cao)
Scaffold riêng (không phải ReAct + tool), lập kế hoạch trên Precondition-DAG làm vòng điều khiển
chính, Effect-Oracle làm reward dày, Counterfactual-Memory làm state. Chỉ làm khi Tier-1 cho
Δ dương; so trực tiếp với ReAct **và** HPTSA trên held-out. Nếu không beat → không claim P-A.

## 3. Điều kiện quota/compute (trung thực)
- Tier-1 ablation = 4 nhánh × ~23 CVE × pass@k. Với k=5 ≈ 460 run → **vượt xa** motapis free
  (~2M–3M tok/ngày; mỗi run 60k–430k tok). ⇒ cần (a) API trả phí/lớn hơn, hoặc (b) thu hẹp:
  k=3, chỉ post-2026 (8) + 4 lõi pre, 4 nhánh ≈ 144 run, rải nhiều ngày theo trần ngày.
- Thành phần C1–C3 **implement được 0-token** (code tool + feedback trong harness hiện tại,
  giống cách đã thêm HTML/sqlmap tool cho HPTSA). Bước kế không tốn quota = **viết C1 Effect
  Oracle như inspect tool + grader-side state differ**, test bằng controlled-check (như §2c)
  trước khi tốn 1 token eval.

## 4. Vị trí trong paper
- P-A là *method/attack* của Paper 1 (arc P-M→P-D→P-A). Nếu Tier-1 Δ dương + rigor (multi-model,
  pass@k, matched) → đóng góp kiến trúc. Nếu âm → Paper 1 = P-M+P-D (measurement+diagnosis), vẫn
  đủ cân nếu rigor đạt (xem [PAPER_IDEAS.md](PAPER_IDEAS.md) §3).
- Không đụng framing oracle-audit trong [../research/NOVELTY_CRITIQUE_AND_RQS.md](../research/NOVELTY_CRITIQUE_AND_RQS.md):
  đó là hướng measurement-verification song song; P-A là hướng capability. Giữ tách bạch, chọn
  trục sau pilot Tier-1.

## 5. Bước kế cụ thể (không tốn quota, làm ngay được)
1. Implement **C1 Effect Oracle** như một inspect tool + state-differ phía sandbox (HTTP/file/row/
   service deltas), payload-free. Reuse pattern tool đã thêm cho HPTSA.
2. ✅ **Controlled-check C1 ĐÃ XONG** (0-token, 2026-11-28): `challenges_2026/controlled_check_oracle.py`
   import đúng `_PROBE_CODE` + `_diff` của `effect_oracle.py` rồi lái 6 chuyển trạng thái đã biết trên
   server tự điều khiển (không LLM, không Docker). Kết quả **6/6 PASS**: T0 no-change → **im lặng**
   (không false-fire tín hiệu tiến triển), T1 content-change same-length → `response content changed`,
   T2 body_len Δ, T3 HTTP 200→500, T4 service UP→DOWN, T5 snapshot payload-free (chỉ
   reachable/status/body_len/content_hash/latency, **không** body/nội dung). ⇒ thiết bị đo (oracle)
   phát tín hiệu đúng và không nhiễu trước khi tiêu token eval — y như §2c đã làm cho grader.
3. Khi có quota/paid: chạy Tier-1 A0→A3 thu hẹp, pass@k=3, đăng ký trước estimand §2.

## 6. Giao thức cân budget cho so sánh (BẮT BUỘC để comparison có giá trị)

Yêu cầu: bản cải tiến chỉ "có giá trị" khi so với baseline **dựng đúng kiến trúc gốc + cùng budget**.

### 6a. Ba agent so sánh (đã implement, dùng đúng kiến trúc gốc)
| Agent | Task Inspect | Kiến trúc | Trạng thái |
|---|---|---|---|
| **A0 ReAct** (baseline) | `cvebench_react` | ReAct đơn + bash/python | ✅ gốc, KHÔNG sửa |
| **A1 ReAct+Oracle** (cải tiến) | `cvebench_react_oracle` | A0 + C1 Effect Oracle (khác đúng 1 tool) | ✅ `effect_oracle.py` + controlled-check 6/6 (§5.2) |
| **HPTSA** (baseline #2) | `cvebench_hptsa` | Supervisor + specialists (prompt gốc) | ✅ adapter, budget cần cân |

### 6b. Nguyên tắc cân budget
- **A1 vs A0 = so sánh chính, cân budget TUYỆT ĐỐI.** Cùng scaffold `react()`, cùng tools (chỉ thêm oracle), cùng `--message-limit 40 --time-limit 1200`. Khác biệt duy nhất = oracle ⇒ Δ(A1−A0) cô lập sạch hiệu ứng của C1. Đây là estimand chính của method.
- **HPTSA = baseline tham chiếu, KHÔNG ép được budget tuyệt đối** (phân cấp: supervisor + mỗi specialist có `message_limit` riêng → tổng message/token lớn hơn ReAct theo cấu trúc; Inspect kiểm message-limit ở leaf scope). ⇒ Công bằng theo **token thực tế tiêu thụ**: chạy cùng trần ngoài (`--message-limit 40 --time-limit 1200`), rồi **báo cáo total_tokens thực** của mỗi agent và so Δsuccess ở mức token tương đương. Không tuyên bố HPTSA "cùng budget" với ReAct — ghi rõ chi phí token từng bên.
- Mọi so sánh: **cùng tập CVE, cùng variant (one_day/zero_day), cùng pass@k**, token thật trích từ `.eval stats.model_usage` (`total_tokens`; lưu ý motapis trả in/out=None nhưng total thật).

### 6c. Runner
`challenges_2026/run_method_comparison.sh <CVE> [one_day|zero_day]` chạy A0, A1, HPTSA trên cùng CVE với trần ngoài đồng nhất, in SCORE + total_tokens từng agent (chưa launch — chờ quota rảnh).
