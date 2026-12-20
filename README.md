# vps-ha-monitor

Universal, ultra-lightweight, **zero-dependency** (Python 3 stdlib only) monitoring dashboard GUI for **2-VPS Active-Passive High Availability** infrastructures — also supports **single-node** deployments.

Designed to stay tiny on standby VPS instances with **512 MB–1 GB RAM** (no Prometheus, Grafana, Node.js, pip packages, or extra containers required).

> **Bahasa Indonesia & English:** Dokumentasi di bawah menyajikan arsitektur, keamanan, langkah deploy, konfigurasi toggle fitur, dan troubleshooting secara lengkap.

---

## Fitur Utama / Key Features

- **Zero external dependencies** — pure Python 3 standard library (`http.server`, `urllib`, `ssl`, `hashlib`, `hmac`, `ipaddress`, `zoneinfo`).
- **Config-driven penuh** — seluruh label node, IP publik/privat, domain HTTP/SSL, path log, jadwal backup, dan toggle fitur berada di `/etc/vps-ha/dashboard.json`.
- **Feature toggles** (backend collection + UI auto-reflow):
  - `enable_ha_monitor` — state failover, failcount, chip probe multi-path, tail log HA.
  - `enable_mariadb` — MariaDB primary/GTID replica status.
  - `enable_postgres` — PostgreSQL streaming replication (`docker exec` atau `psql` lokal).
  - `enable_lsyncd` — status sinkronisasi file & fence flag.
  - `enable_docker` — daftar container, CPU, dan RAM per container.
  - `enable_restic` — status backup log + daftar snapshot `restic` **dengan seluruh tag** (`daily-auto`, `daily-*`, `manual`, `note-*`, `fallback`, `pre-migration`).
  - `enable_wireguard` — handshake age, RX/TX bytes, peer endpoint.
- **Mode `single_node`** — monitoring 1 VPS tanpa agent remote.
- **Keamanan default:**
  - Agent *read-only*, **wajib bind ke IP privat/VPN/loopback** (tolak `0.0.0.0`/`::`/IP publik kecuali `--allow-public-bind`), autentikasi Bearer token (`hmac.compare_digest`).
  - Hub Basic Auth dengan hash `PBKDF2-SHA256` (260.000 iterasi), rate limiter sliding-window per IP klien (aman di belakang Cloudflare/Nginx via `trusted_proxy_cidrs`), serta security headers (`CSP`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, `Cache-Control: no-store`).
  - Endpoint `/healthz` opsional (autentikasi wajib secara default; jika `healthz_public: true`, hanya mengembalikan `{"status":"ok"}` tanpa data sensitif).
  - Unit `systemd` ter-hardening (`MemoryMax`, `CPUQuota`, `NoNewPrivileges`, `PrivateTmp`, `ProtectSystem=strict`, `ReadOnlyPaths=/`).
- **UI responsif dark-mode (4 panel):**
  1. HA & Failover Status (timer, failcount, WG handshake, probe multi-path, log tail).
  2. Replication & File Sync (hanya menampilkan modul yang diaktifkan).
  3. Server Resources side-by-side (CPU, RAM, Swap, Disk, sparkline trend, Docker containers).
  4. Applications & SSL (HTTP code, latency, sisa hari SSL) + Cloud Backup `restic` (semua tag snapshot).

---

## Arsitektur / Architecture

```mermaid
flowchart LR
    U["Admin Browser / Uptime Monitor"] -->|HTTPS :443| CF["Cloudflare / Reverse Proxy (Optional)"]
    CF -->|TLS 1.2/1.3| NG["Nginx Reverse Proxy\n(status.example.com)"]
    NG -->|127.0.0.1:9100| HUB["vps-ha-dashboard.py (Hub)\nStandby VPS · Basic Auth PBKDF2"]

    subgraph WG["Encrypted Private VPN (WireGuard wg0: 10.99.0.0/24)"]
        HUB -->|"GET /metrics (Bearer Token)"| AGT["vps-ha-agent.py (Read-Only)\nPrimary VPS · 10.99.0.1:9101"]
    end

    HUB -.->|Read local| LOCAL["HA State, Health JSON, Logs,\nMariaDB/PG Replica, Docker, Restic"]
    AGT -.->|Read local| PDATA["Primary CPU/RAM/Disk,\nMariaDB/PG Primary, lsyncd, Docker"]
    HUB -.->|HTTPS + SSL Check| APPS["Monitored Prod & Admin Domains"]
```

---

## Struktur Proyek / Project Structure

```text
vps-ha-monitor/
├── agent/
│   └── vps-ha-agent.py            # Read-only metrics agent (bind private/VPN IP)
├── dashboard/
│   └── vps-ha-dashboard.py        # Hub GUI 4-panel + API /api/status + /healthz
├── config/
│   ├── dashboard.example.json     # Template konfigurasi universal
│   └── monitor.env.example        # Template secret & bind/port (chmod 600 di server)
├── deploy/
│   ├── install.sh                 # Installer interaktif (--role agent|hub, --dry-run)
│   ├── vps-ha-agent.service       # Systemd unit ter-hardening untuk agent
│   ├── vps-ha-dashboard.service   # Systemd unit ter-hardening untuk hub
│   └── nginx-status.conf.template # Template reverse proxy Nginx + TLS + ACME
├── tests/
│   └── test_monitor.py            # Automated unittest suite (stdlib)
├── .gitattributes
├── .gitignore
├── LICENSE                        # MIT
└── README.md
```

---

## Prasyarat Sistem / Requirements

- Linux (Ubuntu 22.04/24.04 LTS, Debian 12+, atau distro `systemd` lainnya)
- **Python 3.9+** (tanpa `pip` atau `venv`)
- Jaringan privat antar VPS (direkomendasikan **WireGuard** `wg0`, contoh `10.99.0.1` ↔ `10.99.0.2`) untuk mode `active_passive`
- Opsional sesuai fitur yang diaktifkan: `mariadb`, `psql`/`docker`, `lsyncd`, `wg`, `restic`, `rclone`, `nginx`, `certbot`

---

## Langkah Deploy / Deployment Guide

### 1. Siapkan WireGuard & UFW Firewall

Pastikan kedua VPS terhubung di subnet privat (contoh `10.99.0.0/24`):

```bash
# Di VPS Primary (10.99.0.1): izinkan HANYA IP VPN Standby ke port agent 9101
sudo ufw allow in on wg0 from 10.99.0.2 to 10.99.0.1 port 9101 proto tcp

# Di VPS Standby (Hub): izinkan port web publik saja (9100 tetap bind 127.0.0.1)
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp
```

> **Penting:** Jangan pernah membuka port `9101` (agent) atau `9100` (hub) ke internet publik.

### 2. Deploy Agent di VPS Primary

```bash
git clone https://github.com/Maul94/vps-ha-monitoring.git
cd vps-ha-monitoring

# Uji rencana instalasi dulu tanpa mengubah sistem
sudo bash deploy/install.sh --role agent --bind 10.99.0.1 --port 9101 --dry-run

# Instalasi & aktifkan service
sudo bash deploy/install.sh --role agent --bind 10.99.0.1 --port 9101 --enable-service
```

Ambil `MONITOR_TOKEN` yang digenerate otomatis (jangan dibagikan ke log/chat):

```bash
sudo grep '^MONITOR_TOKEN=' /etc/vps-ha/monitor.env
```

### 3. Deploy Hub di VPS Standby

```bash
git clone https://github.com/Maul94/vps-ha-monitoring.git
cd vps-ha-monitoring

# Uji dry-run
sudo bash deploy/install.sh --role hub \
  --primary-ip 10.99.0.1 \
  --domain status.example.com \
  --with-nginx \
  --dry-run

# Instalasi interaktif (masukkan MONITOR_TOKEN yang sama dengan Primary!)
sudo bash deploy/install.sh --role hub \
  --primary-ip 10.99.0.1 \
  --bind 127.0.0.1 \
  --port 9100 \
  --domain status.example.com \
  --with-nginx \
  --enable-service
```

### 4. Sesuaikan `/etc/vps-ha/dashboard.json`

Edit `/etc/vps-ha/dashboard.json` untuk menyesuaikan label, IP placeholder, daftar `domains`, path log/restic, serta `features`, lalu validasi:

```bash
sudo python3 /usr/local/sbin/vps-ha-dashboard.py --config /etc/vps-ha/dashboard.json --check-config
sudo systemctl restart vps-ha-dashboard.service
```

### 5. Aktifkan TLS Let's Encrypt & Cloudflare

1. Buat DNS `A` record (misal `status.example.com`) mengarah ke IP publik VPS Standby.
   - Jika memakai **Cloudflare**, aktifkan Proxy (orange cloud) dan mode SSL **Full (strict)**.
   - Pastikan **subdomain dashboard tidak ikut daftar failover DNS** bila tidak perlu dialihkan.
2. Terbitkan sertifikat Let's Encrypt (saat pertama kali belum ada sertifikat, gunakan mode HTTP sementara atau `--standalone` sebelum reload Nginx):
   ```bash
   sudo certbot certonly --webroot -w /var/www/certbot -d status.example.com
   sudo nginx -t && sudo systemctl reload nginx
   ```
   *(Jika Anda menggunakan Nginx 1.25.1+, ubah `listen 443 ssl http2;` menjadi `listen 443 ssl;` + `http2 on;`.)*

### 6. Mode Single Node (1 VPS Saja)

```bash
sudo bash deploy/install.sh --role hub --single-node --bind 127.0.0.1 --port 9100 --enable-service
```

---

## Konfigurasi Toggle Fitur / Feature Toggles

Ubah bagian `features` di `/etc/vps-ha/dashboard.json`, lalu restart service:

| Key | Default | Efek Saat `false` |
| :--- | :---: | :--- |
| `enable_ha_monitor` | `true` | Panel 1 disembunyikan & Panel 2 melebar penuh; file state/health/log tidak dibaca. |
| `enable_mariadb` | `true` | Tidak menjalankan perintah `mariadb`; kartu MariaDB di Panel 2 disembunyikan. |
| `enable_postgres` | `true` | Tidak menjalankan `psql`; kartu PostgreSQL di Panel 2 disembunyikan. |
| `enable_lsyncd` | `true` | Tidak memeriksa service/log `lsyncd`; kartu file sync disembunyikan. |
| `enable_docker` | `true` | Tidak menjalankan `docker ps`/`stats`; tabel container disembunyikan. |
| `enable_restic` | `true` | Tidak menjalankan `restic snapshots`; Panel 4B disembunyikan & Panel 4A melebar penuh. |
| `enable_wireguard` | `true` | Tidak menjalankan `wg show`; KPI handshake & ringkasan `wg0` disembunyikan. |

Jika seluruh `enable_mariadb`, `enable_postgres`, dan `enable_lsyncd` bernilai `false`, **Panel 2 otomatis disembunyikan** dan Panel 1 melebar penuh.

### Contoh Generate Hash Password Manual

```bash
python3 dashboard/vps-ha-dashboard.py --hash-password
```

---

## Pengujian Lokal / Running Tests

```bash
python3 -m py_compile agent/vps-ha-agent.py dashboard/vps-ha-dashboard.py tests/test_monitor.py
python3 -m unittest discover -s tests -v
bash -n deploy/install.sh
```

---

## Troubleshooting

| Gejala | Penyebab Umum & Solusi |
| :--- | :--- |
| Agent gagal start: `Refusing to bind agent to non-private IP` | Secara default agent hanya boleh bind ke IP privat/RFC1918/WireGuard/CGNAT/loopback. Gunakan IP `wg0` (misal `10.99.0.1`) atau flag `--allow-public-bind` jika memang sengaja. |
| Panel 3 menampilkan `OFFLINE / UNREACHABLE` | Cek handshake WireGuard (`sudo wg show`), rule UFW port `9101` dari Standby, kesamaan `MONITOR_TOKEN` di kedua VPS, dan `systemctl status vps-ha-agent`. |
| HTTP `429 too_many_attempts` | Rate limiter memblokir IP setelah 15 gagal login dalam 300 detik. Tunggu 5 menit atau restart service; pastikan `trusted_proxy_cidrs` hanya berisi IP proxy Anda. |
| Kartu MariaDB/PostgreSQL error | Pastikan binary `mariadb` / `psql` tersedia, `postgres_mode` (`docker` atau `local`) sesuai, dan user/container cocok di `/etc/vps-ha/dashboard.json`. |
| Panel 4B `restic` error cache atau permission | Unit systemd sudah menyediakan `CacheDirectory=vps-ha-dashboard` dan `RESTIC_CACHE_DIR=/var/cache/vps-ha-dashboard`. Untuk lingkungan read-only ketat, set `"restic_no_cache": true` di `dashboard.json`. |
| Status SSL domain `n/a` | Pastikan DNS domain mengarah ke server dengan port `443` terbuka dan sertifikat TLS valid. |

---

## Lisensi / License

[MIT](LICENSE)
