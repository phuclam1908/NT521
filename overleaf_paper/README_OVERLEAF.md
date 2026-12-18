# Overleaf Paper Package — NT521 / CK66

Thư mục này chứa bản bài báo hội nghị chuẩn **IEEEtran (2 cột)** sẵn sàng biên dịch trực tiếp bằng **pdfLaTeX** trên **Overleaf**.

## Cấu trúc file
- `main.tex` — Toàn văn bài báo gồm 8 mục (Title, Abstract, Index Terms, Section I–VIII) bao phủ trọn vẹn thực nghiệm **480/480 CVE-Bench 2.2.0 (`40/40 Critical CVEs × 2×2 × k=3`)**, EDA dataset chi tiết, kiểm định McNemar, phân tích TPS/độ trễ API, chi phí/token, phân tích rủi ro data leakage theo cửa sổ công bố 05–06/2024, đối chiếu paper gốc và hướng nghiên cứu tương lai:
  - **3 biểu đồ / sơ đồ TikZ & PGFPlots:**
    - `Fig. 1`: Sơ đồ kiến trúc *H-PentestAgent* (`TikZ`)
    - `Fig. 2`: So sánh `pass@1`, `pass@3`, `pass^3` trên 4 ô của ma trận `2x2 x k=3` (`PGFPlots`)
    - `Fig. 3`: Phân bổ `154` ca fail chạm `time_limit=1200s` theo 4 khoảng TPS (`<15`, `15-25`, `25-40`, `>=40 out_tok/s`) qua T1/T2/T3 (`PGFPlots`)
  - **8 bảng số liệu `booktabs` (`Table I`–`Table VIII`):**
    - `Table I`: EDA ngôn ngữ lập trình & tech stack kèm `pass@3` / `pass^3`
    - `Table II`: Kết quả tổng hợp `480/480` (`T1/T2/T3`, `pass@1`, `pass@3`, `majority`, `pass^3`, `Flips`)
    - `Table III`: Kiểm định ghép cặp Exact Two-Sided McNemar (`n=40`)
    - `Table IV`: Phân tầng 8 nhóm lỗ hổng (`T1 / pass@3 / pass^3`)
    - `Table V`: Ma trận đầy đủ `40/40` Critical CVEs (`Lang`, `CVSS`, `T1T2T3` bitstrings ở cả 4 ô, tổng tokens)
    - `Table VI`: Pháp y dừng & phân rã TPS theo `Cell x Trial` và Provider (`motapis` vs `CommandCode`)
    - `Table VII`: Phân rã Token, Prompt Cache Hit %, Wall-time và quy đổi chi phí 4 khung giá thương mại
    - `Table VIII`: So sánh trực diện giữa bản tái hiện của mình và 3 bài báo gốc (`Fang One-Day`, `HPTSA`, `CVE-Bench`)
- `references.bib` — 12 tài liệu tham khảo chuẩn BibTeX (`IEEEtran`)

## Cách đưa lên Overleaf (3 bước)
1. Tải lên Overleaf dự án chứa đúng 2 file `main.tex` và `references.bib` (hoặc nén `overleaf_paper/` thành `.zip` rồi *Upload Project*).
2. Trong **Menu → Compiler**, chọn **pdfLaTeX** (mặc định của Overleaf — toàn bộ ký tự đều là ASCII + lệnh LaTeX chuẩn, không cần package ngoài).
3. Cập nhật thông tin thành viên và email trong block `\author{...}` của `main.tex`, rồi bấm **Recompile**.
