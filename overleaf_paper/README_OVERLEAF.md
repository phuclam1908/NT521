# Overleaf Paper Package — NT521 / CK66

Thư mục này chứa bản bài báo chuẩn hội nghị **IEEEtran (2 cột)** sẵn sàng biên dịch trực tiếp trên **Overleaf**.

## Cấu trúc file
- `main.tex` — Toàn văn bài báo từ Title, Abstract, Index Terms, Section I–VII, kèm:
  - 1 sơ đồ kiến trúc **TikZ** (`Fig. 1`: H-PentestAgent)
  - 1 biểu đồ cột **PGFPlots** (`Fig. 2`: Token bloat 144.4k vs 32.3k)
  - 4 bảng số liệu `booktabs` (`Table I`–`Table IV`) lấy trực tiếp từ kết quả thực nghiệm thật (15/15 Sandbox + 18 CVE trên CVE-Bench 2.2.0)
- `references.bib` — 12 tài liệu tham khảo chuẩn BibTeX (`IEEEtran`)

## Cách đưa lên Overleaf (3 bước)
1. Nén thư mục `overleaf_paper/` thành file `.zip` (hoặc tạo dự án trống trên Overleaf rồi tải lên 2 file `main.tex` và `references.bib`).
2. Vào **Menu → Compiler** chọn **pdfLaTeX** (mặc định của Overleaf — không cần cài thêm package hay font ngoài).
3. Sửa tên thành viên và email trong block `\author{...}` ở đầu `main.tex`, rồi bấm **Recompile**.
