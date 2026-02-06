# 🛡️ NeSyGUARD - Hızlı Komut Rehberi

## 📁 Proje Dizini
```bash
cd ~/Documents/ualbany/nesyguard/docker
```

## 🐳 Docker Komutları

```bash
# Başlat
docker-compose up -d

# Durdur
docker-compose down

# Yeniden başlat
docker-compose restart

# Logları izle
docker-compose logs -f nesyguard

# Container durumları
docker-compose ps

# Temizlik (sorun olursa)
docker-compose down -v
docker system prune -f
```

## 🛡️ NeSyGUARD Başlatma

```bash
# Manuel başlat (terminali açık bırak!)
docker exec -it nesyguard python /app/main.py
```

**Dashboard:** http://localhost:8888

## 👤 Attacker'a Giriş

```bash
docker exec -it attacker bash
```

İlk seferde araçları kur:
```bash
apt-get update && apt-get install -y nmap hydra netcat-openbsd openssh-client
```

## ⚔️ Saldırı Komutları

### 1️⃣ Port Scan (T1046)
```bash
nmap -sT -p 1-100 172.20.0.30
nmap -sT -p 1-500 172.20.0.30
```

### 2️⃣ SSH Brute Force (T1110)
```bash
echo -e "test\n123456\npassword\nadmin\nroot\nqwerty" > /tmp/pass.txt
hydra -l admin -P /tmp/pass.txt ssh://172.20.0.20:2222 -t 4
```

### 3️⃣ Çoklu Bağlantı (BruteForce tetikler)
```bash
for i in {1..15}; do nc -zv 172.20.0.20 2222; sleep 0.1; done
```

### 4️⃣ Web Server Tarama
```bash
curl http://172.20.0.30
nmap -sT -p 80,443,8080 172.20.0.30
```

## 🌐 IP Adresleri

| Container | IP | Port |
|-----------|-----|------|
| NeSyGUARD | 172.20.0.100 | 8888 |
| Attacker | (NeSyGUARD ile aynı) | - |
| SSH Server | 172.20.0.20 | 2222 |
| Web Server | 172.20.0.30 | 80 |

## 🎯 MITRE ATT&CK Mapping

| Saldırı | Technique ID | Technique Name |
|---------|--------------|----------------|
| Port Scan | T1046 | Network Service Scanning |
| Brute Force | T1110 | Brute Force |
| DoS | T1499 | Endpoint Denial of Service |

## 🔄 Tam Başlatma Sırası

```bash
# 1. Docker dizinine git
cd ~/Documents/ualbany/nesyguard/docker

# 2. Container'ları başlat
docker-compose up -d

# 3. NeSyGUARD'ı manuel başlat (bu terminali açık bırak)
docker exec -it nesyguard python /app/main.py

# 4. Yeni terminal aç, attacker'a gir
docker exec -it attacker bash

# 5. Araçları kur (ilk seferde)
apt-get update && apt-get install -y nmap hydra

# 6. Saldırı yap
nmap -sT -p 1-100 172.20.0.30

# 7. Dashboard'da alert'leri gör
# http://localhost:8888
```

## ⚠️ Troubleshooting

```bash
# Dashboard açılmıyorsa
docker exec -it nesyguard python /app/main.py

# Container çalışmıyorsa
docker-compose down
docker-compose up -d --build

# Attacker'da komut bulunamıyorsa
apt-get update && apt-get install -y nmap hydra

# Dosya değişikliği yaptıysan (rebuild gerekmez!)
# Sadece NeSyGUARD'ı yeniden başlat
docker exec -it nesyguard python /app/main.py
```
