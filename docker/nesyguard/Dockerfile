FROM python:3.11-slim

WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y \
    tcpdump \
    iproute2 \
    net-tools \
    nmap \
    netcat-openbsd \
    curl \
    libpcap-dev \
    procps \
    && rm -rf /var/lib/apt/lists/*

# Install Python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application
COPY . .

EXPOSE 8888

# Directly run main.py (no entrypoint)
CMD ["python", "main.py"]