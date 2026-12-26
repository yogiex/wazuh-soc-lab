# Wazuh SOC Lab

Lab belajar **Wazuh** (SIEM & XDR) untuk praktik monitoring keamanan.
Simulasi pengumpulan log dari **Sangfor NGAF**, **Web Application Firewall (WAF)**,
**shared hosting** multi-domain, dan **multi-site lab universitas** — semuanya dalam satu Docker Compose.

[![Wazuh](https://img.shields.io/badge/Wazuh-4.14.5-005571?logo=wazuh)](https://wazuh.com)
[![Docker](https://img.shields.io/badge/Docker-%E2%9C%93-2496ED?logo=docker)](https://docs.docker.com/compose/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

> **Catatan:** Lab ini ditujukan untuk pembelajaran di lingkungan lokal/isolasi.
> Kredensial default ditanamkan agar lab langsung berjalan; lihat [Konfigurasi Kredensial](#konfigurasi-kredensial).

## 🛠 Tech Stack

| Teknologi | Versi | Fungsi |
|-----------|-------|--------|
| Wazuh Manager | 4.14.5 | SIEM/XDR engine — agent management, log analysis, alerting |
| Wazuh Indexer | 4.14.5 | OpenSearch-based storage & indexing |
| Wazuh Dashboard | 4.14.5 | OpenSearch Dashboards-based UI — visualisasi & pencarian |
| OpenSearch | 2.19.5 | Penyimpanan alert & event (managed by Wazuh Indexer) |
| Apache httpd | 2.4 | Web server untuk shared hosting & multi-site containers |
| WordPress | 6.x (latest via tarball) | CMS dummy di setiap domain shared hosting |
| PHP | 8.x | Runtime WordPress |
| Ubuntu | 22.04 | Base image shared hosting & multi-site |
| Alpine Linux | 3.21 | Base image log injector |
| Docker Compose | ≥ 2.x | Orkestrasi multi-container |

---

## 📋 Daftar Isi

- [Tech Stack](#-tech-stack)
- [Arsitektur](#-arsitektur)
- [Struktur Folder](#-struktur-folder)
- [Syscollector & Logcollector](docs/SYSCOLLECTOR-LOGCOLLECTOR.md)
- [Persyaratan](#-persyaratan)
- [Cara Menjalankan](#-cara-menjalankan)
- [Konfigurasi & Kustomisasi](#-konfigurasi--kustomisasi)
- [Log Injector](#-log-injector)
- [Mengirim Log Uji](#-mengirim-log-uji)
- [Belajar Membaca Log](#-belajar-membaca-log)
- [Troubleshooting](#-troubleshooting)
- [Lisensi](#-lisensi)

---

## 🏗 Arsitektur

```mermaid
graph TB
    subgraph Sumber Log
        Sangfor["🔥 Sangfor NGAF<br/>Syslog UDP 1514"]
        WAF["🛡️ WAF<br/>Syslog UDP 1514"]
        Shared["🌐 Shared Hosting<br/>5 domain terpisah<br/>Agent: shared-hosting"]
        Multi["🏫 Multi-site Lab<br/>labs.ac.id + 5 subdomain<br/>Agent: multi-site"]
    end
    Injector["🤖 Log Injector<br/>16 attack scenarios<br/>30s cycle"]

    subgraph Wazuh Stack
        Manager["Wazuh Manager<br/>(Syslog UDP receiver,<br/>TCP agent, Auth daemon)"]
        Indexer["Wazuh Indexer<br/>(OpenSearch)"]
        Dashboard["Wazuh Dashboard<br/>(OpenSearch Dashboards)"]
    end

    Injector -->|File inject via docker| Shared
    Injector -->|File inject via docker| Multi
    Injector -->|Syslog UDP| Manager
    Sangfor -->|Log via syslog| Manager
    WAF -->|Log via syslog| Manager
    Shared -->|Log via agent| Manager
    Multi -->|Log via agent| Manager
    Manager -->|Alerts & events| Indexer
    Dashboard -->|Query/Visualize| Indexer
    Dashboard -->|API calls| Manager
```

**Aliran data:**

1. **Log Injector** — container Alpine yang menjalankan orchestrator shell script. Setiap 30 detik inject log NORMAL, jeda, inject log ATTACK, jeda, ulang.
2. **Injector** menginjeksi file log ke container shared-hosting & multi-site via mounted `/var/run/docker.sock` + `docker exec`.
3. **Sangfor NGAF** dan **WAF** — injector mengirim log mentah ke Wazuh Manager via **syslog UDP** (port 1514) menggunakan `nc -u`.
4. **FIM (File Integrity Monitoring)** — injector membuat/memodifikasi file di agent container untuk trigger syscheck.
5. **Container shared hosting** menjalankan Apache + MariaDB + WordPress + Wazuh Agent (terkoneksi via **TCP 1514**). Agent membaca log dari lima domain terpisah (`domain1.ac.id` … `domain5.ac.id`).
6. **Container multi-site lab** mensimulasikan portal `labs.ac.id` dengan lima subdomain
   (prosman, keamanan, jaringan, web, data). Agent membaca satu access log gabungan
   (virtual host membedakan lewat `vhost`).
7. Manager menganalisis log menggunakan **decoder** dan **rule** (termasuk custom decoder untuk Sangfor/WAF), menghasilkan alert.
8. Alert disimpan di **Wazuh Indexer** (OpenSearch).
9. **Wazuh Dashboard** menampilkan visualisasi dan pencarian interaktif (port **5601**).
10. **Agent auto-registration:** Agent container mendaftar otomatis ke manager via REST API
    pada startup — tanpa perlu `docker exec` manual. Agent `shared-hosting` juga otomatis
    masuk group `wordpress-hosting` sehingga FIM & SCA langsung aktif.
11. **Format access log `wazuh-vhost`:** Apache menambahkan `%v` di akhir baris log;
    decoder `apache-vhost` memetakannya ke `data.vhost` dan `data.ua` agar query
    di modul `learning/` bekerja. `ossec.conf` memuat `etc/decoders` lebih dulu
    agar decoder kustom ini tidak tertimpa decoder native `web-accesslog`.
12. **Proses Linux & outbound ESTABLISHED:** `syscollector` (`<processes>yes</processes>`,
    `<ports all="yes">yes</ports>`, interval `5m`) mengisi index state
    `wazuh-states-inventory-processes` dan `wazuh-states-inventory-ports`
    (`interface.state: established`). `logcollector` juga menjalankan
    [collect-telemetry.sh](collect-telemetry.sh) tiap 60 detik (`ps`/`ss` serta
    inspeksi artefak `/proc` & webroot) dan membaca telemetry simulasi injector,
    untuk alert kustom `100057–100059` dan `100070–100105`.
    Detail konfigurasi ada di [SYSCOLLECTOR-LOGCOLLECTOR.md](docs/SYSCOLLECTOR-LOGCOLLECTOR.md).
13. **Log panel CyberPanel / aaPanel:** agent memantau path panel nyata bila
    terpasang, serta `/var/log/panels/{cyberpanel,aapanel}.log` untuk simulasi
    injector (rule `100060–100064`).
14. **Deteksi Fileless & Masquerading:** mode `artifacts` mendeteksi executable
    terhapus / `memfd` / `/dev/shm` (fileless, `100090–100094`) dan nama proses
    atau file yang menyamar sebagai legitimasi sistem/media
    (`100100–100105`), dengan korelasi pada agent yang sama.

---

## 📁 Struktur Folder

```
.
├── config/
│   ├── wazuh_indexer/                 # Konfigurasi OpenSearch indexer
│   │   ├── ingest-attack-type.json    # Contoh pipeline opsional (tidak dipasang otomatis)
│   │   └── opensearch.yml
│   ├── wazuh_indexer_ssl_certs/       # Sertifikat SSL (di-generate, gitignored)
│   ├── wazuh_agent/
│   │   └── local_internal_options.conf # sca.remote_commands=1 untuk policy SCA remote
│   ├── wazuh_manager/
│   │   ├── local_decoder.xml          # Custom decoder Apache, Nginx, Sangfor, WAF, panel & telemetry
│   │   ├── local_rules.xml            # Custom rules 100002–100105
│   │   ├── local_internal_options.conf
│   │   ├── ossec.conf                 # Manager config (syslog receiver + indexer)
│   │   └── shared/wordpress-hosting/
│   │       ├── agent.conf             # Group config: FIM + SCA
│   │       └── sca/wordpress_hardening.yml  # SCA policy WordPress
│   └── wazuh_dashboard/
│       ├── opensearch_dashboards.yml
│       └── wazuh.yml                  # API connection (run_as: false)
├── docs/                              # Studi kasus & dokumentasi
│   ├── CASE-STUDY-SEO-CLOAKING.md
│   ├── STRUKTUR-FOLDER.md
│   ├── SYSCOLLECTOR-LOGCOLLECTOR.md # Detail syscollector & logcollector agent
│   └── screenshots/
├── learning/                          # 15 modul query Wazuh Dashboard
├── scripts/
│   ├── orchestrator.sh                # Main entrypoint injector
│   ├── orchestrator.conf              # Timing, scenarios, intensity
│   ├── inject-common.sh               # Library fungsi inject
│   └── scenarios/                     # 17 skrip skenario serangan
├── .env.example                       # Template kredensial & port
├── .github/workflows/ci.yml           # CI lint & validasi
├── docker-compose.yml                 # Orkestrasi semua service
├── Dockerfile.injector                # Image injector (Alpine + docker-cli)
├── Dockerfile.shared                  # Image shared hosting (5 domain)
├── Dockerfile.multi-site              # Image multi-site (labs.ac.id)
├── entrypoint.sh                      # Startup script multi-site
├── entrypoint-wordpress.sh            # Startup script shared hosting (auto DB + WP)
├── register-agent.sh                  # Auto-register agent via Wazuh API
├── shared-hosting.conf                # VirtualHost Apache untuk shared hosting
├── multi-site.conf                    # VirtualHost Apache untuk multi-site
├── wazuh-agent-shared.conf            # Konfigurasi agent shared hosting
├── wazuh-agent-multisite.conf         # Konfigurasi agent multi-site
└── README.md
```

---

## 🔧 Persyaratan

- **Docker Engine** ≥ 20.10
- **`docker compose`** (plugin) atau **`docker-compose`** (standalone ≥ 2.x)
- RAM minimal **6 GB** (direkomendasikan 8 GB)
- Port yang tersedia (dapat diubah lewat `.env`):
  - `5601` → Wazuh Dashboard (HTTPS, **loopback only**)
  - `9200` → Wazuh Indexer (**loopback only**)
  - `1514/udp` → Syslog receiver (**loopback only**)
  - `1514/tcp` → Agent connection (secure, internal network)
  - `1515` → Agent enrollment (**loopback only**, password acak)
  - `55000` → Wazuh API (**loopback only**)
  - `7070` → Shared hosting (multi-domain)
  - `7071` → Multi-site lab

> Untuk menerima syslog/agent dari perangkat di host lain, hapus prefiks `127.0.0.1:`
> pada port terkait di `docker-compose.yml` dan sesuaikan `<allowed-ips>` di `ossec.conf`.

---

## 🚀 Cara Menjalankan

### 1. Clone repository

```bash
git clone https://github.com/yogiex/wazuh-soc-lab.git
cd wazuh-soc-lab
```

### 2. (Opsional) Sesuaikan kredensial & port

```bash
cp .env.example .env
# Edit .env sesuai kebutuhan
```

> Jika mengubah `API_PASSWORD` di `.env`, perbarui juga `config/wazuh_dashboard/wazuh.yml`
> agar kredensial API dashboard tetap cocok. Login Dashboard memakai user OpenSearch Security
> (`kibanaserver` / `kibanaserver` default), bukan variabel `.env`.

### 3. Generate Sertifikat SSL

Sertifikat **tidak** disimpan di repository (private key di-`.gitignore`).
Generate dengan `wazuh-docker` versi yang sama:

```bash
cd /tmp
git clone https://github.com/wazuh/wazuh-docker.git -b v4.14.5
cd wazuh-docker/single-node

docker-compose -f generate-indexer-certs.yml run --rm generator

# Salin ke folder proyek
cp -r config/wazuh_indexer_ssl_certs/* "$OLDPWD/config/wazuh_indexer_ssl_certs/"
```

Folder `config/wazuh_indexer_ssl_certs/` harus berisi:
`root-ca.pem`, `indexer.pem`, `indexer-key.pem`, `wazuh-manager.pem`,
`wazuh-manager-key.pem`, `dashboard.pem`, `dashboard-key.pem`.

### 4. Bangun dan jalankan lab

```bash
docker-compose up -d --build
```

Tunggu beberapa menit hingga semua container berjalan (`docker-compose ps`).

### 5. Akses layanan

- **Wazuh Dashboard**: [https://localhost:5601](https://localhost:5601)
  Username: `kibanaserver` / Password: `kibanaserver`
  > Jika dashboard menampilkan **"No agents were added to the manager"** meski agent sudah terdaftar,
  > pastikan `run_as: false` di `config/wazuh_dashboard/wazuh.yml`, lalu clear browser cookies
  > dan reload halaman. Lihat [Troubleshooting](#-troubleshooting).

![Wazuh Dashboard — Agents overview](docs/screenshots/wazuh-agents.png)
*Dua agent terdaftar: `shared-hosting` (ID 001) dan `multi-site` (ID 002), keduanya aktif mengirim data.*

- **Shared Hosting** (5 domain WordPress):
  Tambahkan domain ke `/etc/hosts`:
  ```bash
  echo '127.0.0.1 domain1.ac.id domain2.ac.id domain3.ac.id domain4.ac.id domain5.ac.id' | sudo tee -a /etc/hosts
  ```
  Buka di browser: `http://domain1.ac.id:7070` (s.d. domain5)
  > Akses via `curl`:
  > ```bash
  > curl -H "Host: domain1.ac.id" http://localhost:7070
  > ```
  >
  > **WordPress admin:** `http://domain1.ac.id:7070/wp-admin`
  > User: `admin` / Pass: `mBatzc2*WyqVAx%@FA`
  > > ⚠️ Injector akan overwrite `wp-config.php` sebagai simulasi webshell — FIM rule 100020/100021 akan trigger.

> #### 🕵️ SEO Cloaking — Akademi Ninja Konoha
>
> Domain `domain1.ac.id` menjalankan **SEO Cloaking** dengan tema **Akademi Ninja Konoha**:
> - **Normal visitor** → landing page legit "Akademi Ninja Konoha — Portal Ninja"
> - **Googlebot** (atau `?cloak=1`) → redirect ke halaman deface seo cloaking
> - Custom Wazuh rules (ID 100020–100034) mendeteksi perubahan FIM + SCA terkait cloaking
>
> | Normal (`http://domain1.ac.id:7070/`) | Cloaked (`http://domain1.ac.id:7070/?cloak=1`) |
> |---|---|
> | ![Akademi Ninja Normal](docs/screenshots/akademi-ninja-normal.png) | ![Akademi Ninja Cloaked](docs/screenshots/akademi-ninja-cloaked.png) |

> #### ⚠️ Dampak Skenario Destruktif & Cara Restore
>
> Skenario `fim-webshell` dan `seo-cloaking` **sengaja menimpa** `wp-config.php`,
> `index.php`, `.htaccess`, dan membuat webshell di `domain1.ac.id` untuk memicu
> FIM/SCA. Setelah itu WordPress domain1 **tidak bisa terhubung ke database**
> (password di `wp-config.php` diganti `compromised_pass123`) sampai di-restore.
>
> Untuk mengembalikan ke kondisi bersih, cukup restart container:
>
> ```bash
> docker-compose restart shared-hosting
> ```
>
> `entrypoint-wordpress.sh` menyimpan password DB asli di `/root/.wp_db_pass_*`
> (di luar webroot), sehingga restart memulihkan kredensial DB di `wp-config.php`
> tanpa mengikuti password tiruan dari injector. Untuk restore total termasuk
> `index.php`, `.htaccess`, serta artefak SCA lain yang ditulis injector, gunakan
> `docker-compose up -d --build --force-recreate shared-hosting`.

- **Multi-site Lab** (labs.ac.id & subdomain):
  ```bash
  curl -H "Host: labs.ac.id" http://localhost:7071
  curl -H "Host: prosman.labs.ac.id" http://localhost:7071
  curl -H "Host: keamanan.labs.ac.id" http://localhost:7071
  # … s.d. data.labs.ac.id
  ```

---

## ⚙️ Konfigurasi & Kustomisasi

### Konfigurasi Kredensial

Seluruh kredensial & port dapat diubah lewat `.env` (lihat `.env.example`).
Nilai default tetap sama dengan konfigurasi bawaan agar `docker-compose up -d --build` langsung berjalan tanpa `.env`.

| Variabel | Default | Dipakai di |
|----------|---------|------------|
| `WAZUH_VERSION` | `4.14.5` | Tag image Wazuh |
| `INDEXER_PASSWORD` | `MyStr0ngP@ssw0rd!` | Indexer, Manager, Dashboard |
| `API_USERNAME` / `API_PASSWORD` | `wazuh` / `MyS3cur3P@ss!` | Manager, Dashboard, `register-agent.sh` |
| `DASHBOARD_PORT` | `5601` | Port host Dashboard (loopback) |
| `SHARED_HOSTING_PORT` | `7070` | Port host Shared Hosting |
| `MULTI_SITE_PORT` | `7071` | Port host Multi-site |

> `config/wazuh_dashboard/wazuh.yml` berisi kredensial API untuk login dashboard
> dan perlu disesuaikan manual bila `API_PASSWORD` diubah.

Policy SCA yang didistribusikan lewat folder `etc/shared/` memakai check `c:`,
sehingga `config/wazuh_agent/local_internal_options.conf` mengaktifkan
`sca.remote_commands=1` pada kedua agent (default Wazuh = `0`, yang membuat
semua check `c:` berstatus `INVALID`).

### Custom Decoder & Rule (Sangfor NGAF & WAF)

Decoder kustom berikut tersedia di `config/wazuh_manager/local_decoder.xml`:

| Decoder | Pemetaan Field |
|---------|---------------|
| **Apache vhost** | `srcip`, `method`, `uri`, `http_status`, `bytes`, `ua`, `vhost` |
| **Nginx error** | `nginx_level`, `nginx_pid`, `srcip`, `uri` / `nginx_msg` |
| **Sangfor NGAF** | `devid`, `srcip`, `dstip`, `actions`, `attack_type`, `policy`, `type`, `severity` |
| **WAF** | `srcip`, `dstip`, `actions`, `attack_type`, `rule`, `method`, `uri`, `waf_status` |
| **CyberPanel / aaPanel** | `panel_event`, `srcip`, `panel_user`, `panel_action`, `panel_target`, `panel_status` |
| **Linux process (`PROC`)** | `proc_pid`, `proc_ppid`, `proc_user`, `proc_comm`, `proc_args` |
| **Outbound (`OUTBOUND`)** | `proc_user`, `srcip`, `srcport`, `dstip`, `dstport`, `conn_state`, `proc_pid`, `proc_comm` |
| **Host artifact (`HOSTART`)** | `artifact_type`, `proc_pid`, `proc_user`, `proc_comm`, `artifact_path` |

Custom rules di `config/wazuh_manager/local_rules.xml`:

| Rule ID | Level | Kategori |
|---------|-------|----------|
| 100002–100005 | 5–12 | Sangfor NGAF (blocked, high/medium severity, generic) |
| 100010–100015 | 5–12 | WAF (SQLi, XSS, 403, LFI, RCE, generic) |
| 100020–100022 | 5–7 | FIM (modified, new file, deleted); 100020/100021 membawa group `fim_base,` |
| 100030 | 12 | SEO Cloaking: ≥4 perubahan file per agent dalam 120 detik (`if_matched_group fim_base,`) |
| 100034 | 7 | SEO Cloaking: Googlebot/Bingbot/Yandex akses path mencurigakan |
| 100040–100042 | 10–12 | Apache: SQLi, XSS, automated scanner UA |
| 100043–100044 | 10–13 | Apache: high-frequency scan & wp-login brute force |
| 100050–100052 | 10–12 | PHP2Shell: php-cgi/FPM RCE (`CVE-2012-1823`, `CVE-2019-11043`) & webshell |
| 100053–100056 | 10–13 | Nginx2Root: nginx traversal/crash (`CVE-2013-2028`) & `www-data → root` privesc |
| 100057–100059 | 12–14 | PHP2Shell lanjutan: eksekusi webshell / `.jpg.php`, korelasi exploit, interpreter PHP pasca-eksploit |
| 100060–100064 | 10–13 | CyberPanel/aaPanel: login gagal, brute force & aksi sensitif panel |
| 100070–100073 | 8–12 | Proses Linux: reverse shell, miner, shell dari web user, binary jaringan |
| 100080–100083 | 9–13 | Outbound ESTABLISHED: port C2, web user ke IP publik, beaconing, port admin/DB |
| 100090–100094 | 11–14 | Fileless: `deleted_exe`, `memfd`, `/dev/shm`, interpreter/base64/`LD_PRELOAD`, korelasi |
| 100100–100105 | 11–14 | Masquerading: nama proses/file palsu, ekstensi ganda, dotfile, ELF tersamar, korelasi |

### Menambah Custom Decoder & Rule Baru

Edit file di `config/wazuh_manager/`:

1. **`local_decoder.xml`** – definisikan cara mem-parse log mentah.
2. **`local_rules.xml`** – tentukan rule alert berdasarkan field hasil parsing.

> **⚠️ Reserved words:** Jangan gunakan `action`, `status`, atau `type` sebagai `<field name>`.
> Gunakan prefiks seperti `actions`, `attack_type`, `waf_status`.

Setelah mengedit, restart manager:

```bash
docker-compose restart wazuh-manager
```

### Mengirim Log dari Perangkat Asli

Arahkan syslog perangkat Anda ke `<ip-host>:1514/udp` (Sangfor/WAF) atau daftarkan agent ke port `1514/tcp`.

Contoh konfigurasi Sangfor NGAF:

```
Log server: <ip-host>
Port: 1514
Protokol: UDP
Format: syslog (RFC 3164/5424)
Field: devid, src, dst, actions, attack_type, policy, type, severity
```

**Agent auto-registration:**
Container agent (`shared-hosting`, `multi-site`) otomatis mendaftar ke manager via API saat pertama kali dijalankan. Tidak perlu registrasi manual — cukup `docker-compose up -d --build`.

### Menambah Domain di Shared Hosting

1. Tambahkan direktori di `Dockerfile.shared` (loop `for i in 1 2 …` atau baris baru).
2. Tambahkan blok `<VirtualHost>` di `shared-hosting.conf`.
3. Tambahkan dua blok `<localfile>` (access dan error) di `wazuh-agent-shared.conf`.
4. Rebuild:
   ```bash
   docker-compose up -d --build shared-hosting
   ```

### Menambah Subdomain di Multi-site Lab

1. Buat folder baru di dalam `Dockerfile.multi-site` (misal `/home/labs.ac.id/public_html/iot`).
2. Tambahkan `<VirtualHost>` di `multi-site.conf`.
3. Karena semua subdomain menulis ke file log yang sama, **tidak perlu mengubah agent config**.
4. Rebuild:
   ```bash
   docker-compose up -d --build multi-site
   ```

---

## 🤖 Log Injector

Container **injector** otomatis menghasilkan log uji secara periodik — tanpa perlu menulis command manual.

### Arsitektur

| Komponen | Fungsi |
|----------|--------|
| `orchestrator.sh` | Main loop: NORMAL → sleep 30s → ATTACK → sleep 30s → repeat |
| `orchestrator.conf` | Konfigurasi timing, scenario enabled, intensity |
| `inject-common.sh` | Library: `inject_apache`, `inject_auth`, `inject_syslog`, `inject_file` |
| `scenarios/*.sh` | 17 scenario scripts untuk berbagai tipe serangan |

### Metode Injection

| Metode | Target | Mekanisme |
|--------|--------|-----------|
| **File append** | Apache log & auth.log agent | `docker exec -i <agent> tee -a <file>` |
| **Syslog UDP** | Wazuh Manager port 1514 | `nc -u <manager> 1514` |
| **File create/mod** | FIM trigger di agent | `docker exec <agent> tee` |

### Konfigurasi

Edit `scripts/orchestrator.conf`:

```bash
BASELINE_INTERVAL=30      # Durasi fase NORMAL (detik)
ATTACK_INTERVAL=30        # Durasi fase ATTACK (detik)
CYCLE_MODE="sequential"   # sequential / random / all-once
INTENSITY="high"          # low / medium / high
ENABLED_SCENARIOS="web-recon web-sqli ..."  # Daftar scenario aktif
NORMAL_INJECT="yes"       # Inject traffic normal juga
```

### Scenario Overview

| Scenario | Tipe Log | Tujuan |
|----------|----------|--------|
| `web-recon` | Apache access | Directory busting, path traversal |
| `web-sqli` | Apache access | SQL injection pattern |
| `web-xss` | Apache access | Reflected XSS |
| `web-bruteforce` | Apache access | wp-login brute force |
| `ssh-brute` | auth.log | SSH brute + sudo post-exploit |
| `sangfor-logs` | Syslog UDP | Sangfor NGAF security log |
| `waf-logs` | Syslog UDP | WAF block log |
| `fim-webshell` | File create | Webshell FIM detection |
| `google-site-verification` | File create + Apache access | Googlebot verification + crawl simulation |
| `web-scan` | Apache access | Automated scanner (WPScan, Nikto, WhatWeb, Gobuster, Nuclei) |
| `info-disclosure` | Apache access | Backup file, config disclosure, DB dump, PHP info probes |
| `seo-cloaking` | File create/mod + Apache access | Attack chain lengkap: recon → webshell → cloak → Googlebot crawl → persistence |
| `php2shell` | Apache access + syslog + FIM + telemetry | PHP-CGI/FPM RCE → webshell upload, `.jpg.php`, & interpreter pasca-eksploit |
| `nginx2root` | Syslog UDP + Apache access + auth.log | nginx exploit/misconfig → `www-data` → `root` privesc |
| `panel-logs` | `/var/log/panels/*.log` | CyberPanel/aaPanel login brute force & aksi sensitif panel |
| `process-c2` | `/var/log/soc-telemetry.log` | Proses Linux mencurigakan & outbound ESTABLISHED ke C2/IP publik |
| `fileless-masquerade` | `/var/log/soc-telemetry.log` + Apache access | Fileless (`memfd`, `/dev/shm`, deleted exe, LOLBAS) & penyamar proses/file |

---

## 📨 Mengirim Log Uji

Gunakan `netcat` untuk mengirim log syslog tiruan dari terminal:

```bash
# Log Sangfor NGAF
echo '<134>2026-06-21T10:15:30Z wazuh-injector SangforNGAF devid=NGAF-01 src=192.168.1.100 dst=10.0.0.5 actions=blocked attack_type="SQL Injection" policy="Block High Risk" type=web-attack severity=high' | nc -u -w0 localhost 1514

# Log WAF
echo '<131>2026-06-21T10:16:05Z wazuh-injector WAF-01 src=172.16.0.10 dst=203.0.113.50 actions=blocked attack_type="SQL Injection" rule=SQLi method=GET uri=/login?id=1%27%20OR%20%271%27%3D%271 waf_status=403' | nc -u -w0 localhost 1514
```

> **Catatan:** Field `action` di Sangfor/WAF → `actions`, dan `attack_type` diekstrak dari log.
> `action`, `status`, dan `type` adalah reserved word di Wazuh rules, sehingga dipakai `actions` / `waf_status`.

Log ini akan muncul di Dashboard setelah beberapa detik.

---

## 📖 Belajar Membaca Log

1. Buka **Wazuh Dashboard** → **Discover** (index pattern `wazuh-alerts-*`).
2. Cari event berdasarkan:
   - **Agent**: `agent.name : "shared-hosting"` atau `agent.name : "multi-site"`
   - **Syslog langsung**: ketik `manager.name : "wazuh-manager"` (log Sangfor/WAF tanpa agent)
   - **Domain/Subdomain**: `data.vhost : "domain1.ac.id"` atau `data.vhost : "prosman.labs.ac.id"`
3. Lihat field hasil parsing di `data.*`:
   - **Sangfor NGAF**: `data.devid`, `data.actions`, `data.attack_type`, `data.srcip`, `data.dstip`, `data.policy`, `data.severity`
   - **WAF**: `data.actions`, `data.attack_type`, `data.rule`, `data.method`, `data.uri`, `data.waf_status`
   - **Apache/Nginx**: `data.vhost`, `data.ua`, `data.uri`, `data.http_status`, `data.method`
4. Buat visualisasi: grafik serangan per domain, top attacker IP, traffic per subdomain, dll.

> `data.attack_type` pada alert syslog (Sangfor/WAF) berasal langsung dari field
> yang di-parse decoder. Untuk alert agent, field MITRE tersedia di
> `rule.mitre.technique`; `config/wazuh_indexer/ingest-attack-type.json` adalah
> **contoh pipeline opsional** yang belum dipasang otomatis (bila dipakai, daftarkan
> pipeline di Indexer dan arahkan Filebeat ke pipeline tersebut).

Contoh decoder Sangfor NGAF & WAF sudah tersedia di `local_decoder.xml`, bisa langsung digunakan.
Inventori proses & port ESTABLISHED nyata tersedia di index
`wazuh-states-inventory-processes` dan `wazuh-states-inventory-ports`
(`interface.state: established`), sedangkan alert kustom ada di `wazuh-alerts-*`.
Modul belajar query tersedia di [`learning/`](learning/README.md) (15 modul).

![Wazuh Dashboard — Discover: SEO alerts](docs/screenshots/wazuh-discover-seo.png)
*Discover page menampilkan alert FIM dan SCA alerts terkait SEO Cloaking.*

## 🔧 Troubleshooting

### Dashboard menampilkan "No agents were added to the manager"

**Penyebab:** Token API yang disimpan di browser memiliki `run_as: true` dengan `rbac_roles: []` (tanpa izin).

**Solusi:**

1. Edit `config/wazuh_dashboard/wazuh.yml`, pastikan `run_as: false`.
2. Copy file ke container:
   ```bash
   docker-compose cp config/wazuh_dashboard/wazuh.yml wazuh-dashboard:/usr/share/wazuh-dashboard/data/wazuh/config/wazuh.yml
   ```
3. Restart dashboard:
   ```bash
   docker-compose restart wazuh-dashboard
   ```
4. Clear browser cookies untuk domain `localhost:5601`, reload halaman.

### Website WordPress mengembalikan 403 Forbidden

**Penyebab:** Apache default config memiliki `<Directory />` dengan `Require all denied`,
sementara DocumentRoot mengarah ke `/home/domain*.ac.id/public_html` tanpa `<Directory>`
block yang mengizinkan akses.

**Solusi:** Blok `<Directory /home/>` sudah ditambahkan di `shared-hosting.conf`:
```apache
<Directory /home/>
    Options Indexes FollowSymLinks
    AllowOverride All
    Require all granted
</Directory>
```
Setelah edit, rebuild container:
```bash
docker-compose up -d --build shared-hosting
```

### FIM rules tidak trigger (webshell / file tamper)

**Penyebab:** FIM syscheck dikonfigurasi via **group** (`wordpress-hosting`), bukan di agent local config.
`register-agent.sh` sudah otomatis meng-assign group saat registrasi pertama; langkah di bawah
hanya diperlukan jika agent terdaftar sebelum group config ditambahkan.

**Solusi (manual, jika diperlukan):**

1. Assign agent `shared-hosting` ke group `wordpress-hosting`:
   ```bash
   TOKEN=$(curl -sk -u wazuh:MyS3cur3P@ss! -X POST \
     "https://localhost:55000/security/user/authenticate" | \
     python3 -c "import sys,json; print(json.load(sys.stdin)['data']['token'])")

   curl -sk -X PUT "https://localhost:55000/agents/001/group/wordpress-hosting" \
     -H "Authorization: Bearer $TOKEN"
   ```
   > ID agent `001` adalah contoh; cek ID aktual dengan `GET https://localhost:55000/agents`.

2. Agent akan pull group config dalam beberapa menit, atau restart agent:
   ```bash
   docker-compose restart shared-hosting
   ```
3. Verifikasi agent tergabung di grup:
   ```bash
   curl -sk "https://localhost:55000/agents/001?pretty=true" \
     -H "Authorization: Bearer $TOKEN" | grep group
   ```

Log FIM akan muncul dengan rule ID (lihat `local_rules.xml`):
- **100020** (level 7) — File modified in webroot (`if_sid 550`)
- **100021** (level 5) — New file created in webroot (`if_sid 554`)
- **100022** (level 7) — File deleted from webroot (`if_sid 553`)
- **100030** (level 12) — SEO Cloaking: ≥4 file changes dalam 120 detik (`if_matched_group fim_base,`)

### SCA policy tidak muncul / semua check `INVALID`

**Penyebab:** check berbasis perintah (`c:`) pada policy yang didistribusikan dari
`/var/ossec/etc/shared/` dilewati bila `sca.remote_commands=0` (default Wazuh pada agent).

**Solusi:** `config/wazuh_agent/local_internal_options.conf` sudah di-mount ke
`/var/ossec/etc/local_internal_options.conf` pada `shared-hosting` dan `multi-site`
dengan `sca.remote_commands=1`. Setelah mengubah file ini, restart agent:

```bash
docker-compose restart shared-hosting multi-site
```

### Syscollector / Inventory data tidak muncul di Dashboard

**Penyebab:** Dua hal yang perlu dicek:
- Manager `ossec.conf` harus punya blok `<indexer>` agar Inventory Harvester bisa mengirim data ke OpenSearch.
- `analysisd.syscollector_threads` harus ≥ 1 di `local_internal_options.conf`.

**Solusi:** File-file berikut sudah dikonfigurasi dengan benar:
- `config/wazuh_manager/ossec.conf` — blok `<indexer>` mengarah ke `https://wazuh-indexer:9200`.
- `config/wazuh_manager/local_internal_options.conf` — berisi `analysisd.syscollector_threads=1`.
- `wazuh-agent-shared.conf` / `wazuh-agent-multisite.conf` — menggunakan `<wodle name="syscollector">` (bukan `inventory` yang deprecated).

---

## 📄 Lisensi

Proyek ini dilisensikan di bawah [MIT License](LICENSE) — bebas digunakan, dimodifikasi, dan didistribusikan.

---

**Selamat belajar!**
Jika ada pertanyaan, silakan buka [Issues](https://github.com/yogiex/wazuh-soc-lab/issues) atau kontak penulis.
