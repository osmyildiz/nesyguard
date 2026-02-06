# ═══════════════════════════════════════════════════════════════════════════
# NeSyGUARD IDS - Dockerfile
# ═══════════════════════════════════════════════════════════════════════════

FROM python:3.11-slim

# Sistem bağımlılıkları
RUN apt-get update && apt-get install -y \
    tcpdump \
    iproute2 \
    iputils-ping \
    net-tools \
    libpcap-dev \
    gcc \
    && rm -rf /var/lib/apt/lists/*

# Çalışma dizini
WORKDIR /app

# Python bağımlılıkları
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Uygulama dosyaları
COPY . .

# Log dizini
RUN mkdir -p /app/logs

# Port
EXPOSE 8888

# Başlangıç scripti
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

ENTRYPOINT ["/entrypoint.sh"]
CMD ["python", "main.py"]
