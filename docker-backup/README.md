# 🛡️ NeSyGUARD Mini Lab - Docker Setup

## 📋 Gereksinimler

- Docker Desktop (Apple Silicon için ARM version)
- ~2GB disk alanı
- Model dosyası (`nesyguard_model.pkl`)

---

## 🚀 Hızlı Başlangıç

### 1. Model Dosyasını Kopyala

```bash
# Eğitilmiş modeli models/ klasörüne kopyala
cp ~/Documents/ualbany/nesyguard/models/nesyguard_model.pkl ./models/
```

### 2. Docker'ı Başlat

```bash
# Tüm container'ları build et ve başlat
docker-compose up -d --build

# Logları izle
docker-compose logs -f nesyguard
```

### 3. Dashboard'u Aç

```
http://localhost:8888
```

---

## 🎭 Saldırı Demoları

### Demo 1: Port Scan

```bash
# Attacker container'a gir
docker exec -it attacker bash

# Port scan başlat
nmap -sS 172.20.0.30
nmap -sS 172.20.0.20
nmap -p 1-1000 172.20.0.30
```

**Beklenen:** Dashboard'da "PortScan" alert'i görünecek.

---

### Demo 2: SSH Brute Force

```bash
# Attacker container'a gir
docker exec -it attacker bash

# Hydra ile brute force
hydra -l admin -P /usr/share/wordlists/rockyou.txt ssh://172.20.0.20

# Veya basit şifre listesi ile:
hydra -l admin -p password123 ssh://172.20.0.20
```

**Beklenen:** Dashboard'da "BruteForce" alert'i görünecek.

---

### Demo 3: Web Server Tarama

```bash
# Attacker container'a gir
docker exec -it attacker bash

# Web server'ı kontrol et
curl http://172.20.0.30

# Nikto ile tarama (opsiyonel - kurulması gerekebilir)
nikto -h http://172.20.0.30
```

---

## 🌐 Network Topolojisi

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                        nesyguard-net (172.20.0.0/16)                        │
│                                                                             │
│  ┌─────────────┐   ┌─────────────┐   ┌─────────────┐   ┌─────────────┐     │
│  │  Attacker   │   │ SSH Server  │   │ Web Server  │   │  DB Server  │     │
│  │ 172.20.0.10 │   │ 172.20.0.20 │   │ 172.20.0.30 │   │ 172.20.0.40 │     │
│  │  (Kali)     │   │  (OpenSSH)  │   │  (Nginx)    │   │  (MySQL)    │     │
│  └──────┬──────┘   └──────┬──────┘   └──────┬──────┘   └──────┬──────┘     │
│         │                 │                 │                 │             │
│         └─────────────────┴─────────────────┴─────────────────┘             │
│                                    │                                        │
│                           ┌────────┴────────┐                               │
│                           │   NeSyGUARD     │                               │
│                           │  172.20.0.100   │                               │
│                           │  (IDS + ML)     │                               │
│                           │  Port: 8888     │                               │
│                           └─────────────────┘                               │
└─────────────────────────────────────────────────────────────────────────────┘
```

---

## 📁 Dosya Yapısı

```
nesyguard-docker/
├── docker-compose.yml          # Ana orchestration
├── models/
│   └── nesyguard_model.pkl     # Eğitilmiş ML model
├── nesyguard/
│   ├── Dockerfile
│   ├── requirements.txt
│   ├── entrypoint.sh
│   ├── main.py                 # Ana uygulama
│   ├── templates/
│   │   └── dashboard.html      # Web dashboard
│   └── logs/
└── targets/
    └── web/
        └── html/
            └── index.html
```

---

## 🔧 Komutlar

```bash
# Başlat
docker-compose up -d --build

# Durdur
docker-compose down

# Loglar
docker-compose logs -f nesyguard
docker-compose logs -f attacker

# Container'a gir
docker exec -it attacker bash
docker exec -it nesyguard bash

# Yeniden build
docker-compose build --no-cache nesyguard

# Temizle
docker-compose down -v --rmi all
```

---

## ⚠️ Troubleshooting

### "Model not found" hatası
```bash
# Model dosyasını kontrol et
ls -la ./models/

# Yoksa kopyala
cp ~/Documents/ualbany/nesyguard/models/nesyguard_model.pkl ./models/
```

### "Permission denied" hatası
```bash
# entrypoint.sh izinlerini düzelt
chmod +x nesyguard/entrypoint.sh
```

### Container başlamıyor
```bash
# Logları kontrol et
docker-compose logs nesyguard

# Manuel başlat
docker-compose up nesyguard
```

---

## 📊 Dashboard Özellikleri

- **Real-time Stats:** Paket sayısı, alert sayısı, uptime
- **Live Alerts:** WebSocket ile anlık alert bildirimi
- **MITRE Mapping:** Her alert için ATT&CK teknik ID'si
- **Network Map:** Topoloji görselleştirmesi
- **Packet View:** Son yakalanan paketler

---

## 🎯 MITRE ATT&CK Mapping

| Saldırı | Tactic | Technique ID | Technique Name |
|---------|--------|--------------|----------------|
| Port Scan | Discovery | T1046 | Network Service Scanning |
| Brute Force | Credential Access | T1110 | Brute Force |
| DoS | Impact | T1499 | Endpoint Denial of Service |
| Infiltration | Lateral Movement | T1021 | Remote Services |
