# Dockerfile for NT521 H-PentestAgent & Vulnerability Benchmark Sandbox
FROM python:3.11-slim

# Cài đặt các công cụ hệ thống cơ bản trong Linux sandbox
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    sqlite3 \
    procps \
    git \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Sao chép file cấu hình và cài đặt dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Sao chép toàn bộ mã nguồn
COPY . .

# Thiết lập biến môi trường
ENV PYTHONUNBUFFERED=1
ENV PYTHONPATH=/app/agent_src

# Mặc định khởi chạy mock target server trên cổng 5055
EXPOSE 5055

# Lệnh mặc định: Chạy demo tương tác (hoặc có thể override bằng pytest / benchmark)
CMD ["python", "agent_src/run_demo.py"]
