# 12 — WordPress Security Assessment dengan Wazuh SCA

## 1. Apa itu Wazuh SCA?

**SCA (Security Configuration Assessment)** adalah modul Wazuh yang melakukan
scan terhadap konfigurasi endpoint untuk mendeteksi **misconfigurations**,
**default settings yang tidak aman**, dan **penyimpangan dari security baseline**.

### SCA vs FIM vs Rules — Jangan Tertukar

| Modul | Fungsi | Cara Kerja | Contoh |
|-------|--------|------------|--------|
| **SCA** | Audit konfigurasi | Policy-based scan → pass/fail | "File permission wp-config.php harus 440" |
| **FIM** | Monitor perubahan file | Real-time event → alert | "index.php berubah (siapa? kapan?)" |
| **Rules** | Deteksi serangan | Log analysis → alert | "SQL Injection terdeteksi di URI" |

```
SCA  = "Apa yang salah dengan konfigurasi?"
FIM  = "Apa yang berubah di filesystem?"
Rules = "Apa yang sedang terjadi sekarang?"
```

### Siklus SCA

```
┌─────────────┐     ┌──────────────┐     ┌──────────────┐
│ Policy File │────>│ Agent Scan   │────>│ Dashboard    │
│ (YAML)      │     │ (periodik)   │     │ (pass/fail)  │
└─────────────┘     └──────────────┘     └──────────────┘
       │                    │                     │
       │ define checks      │ jalankan command    │ tampilkan hasil
       │ via rule           │ bandingkan output   │ + rekomendasi
       │                    │ dengan regex         │ remediasi
```

---

## 2. 8 WordPress Misconfigurations (Menurut Wazuh + OWASP)

Berdasarkan [WordPress Hardening Guide](https://wordpress.org/support/article/hardening-wordpress/)
dan [OWASP Top 10](https://owasp.org/Top10/), ada 8 risiko utama:

### 2.1 Vulnerable/Outdated Components — [OWASP A06:2021](https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/)

Plugin, theme, atau WordPress core yang usang memiliki CVE yang sudah publik.
Penyerang tinggal match versi → exploit.

**Contoh nyata di lab:** WordPress di-download `latest.tar.gz` saat build,
tapi tidak pernah di-update. Plugin default Akismet + Hello Dolly tidak dihapus.

### 2.2 File/Folder Permission Salah

| Path | Seharusnya | Akibat Salah |
|------|-----------|--------------|
| Folder (`wp-admin/`) | 755 | Bisa baca/tulis file oleh user lain |
| File (`.htaccess`) | 644 | Bisa baca/menulis konfigurasi redirect |
| `wp-config.php` | 440 | Bocor DB credentials |

### 2.3 Default Database Prefix `wp_`

Banyak SQLi payload yang asumsi prefix `wp_`:

```sql
SELECT * FROM wp_users WHERE user_login = 'admin' -- exploit mengandalkan wp_
```

Ganti ke prefix random (misal `x7k9_`) saat instalasi.

### 2.4 Easily Guessed Usernames

`admin`, `administrator`, `webmaster` — target utama brute force.
Cek user di lab:

```bash
curl -s https://domain1.ac.id/wp-json/wp/v2/users | jq '.[].name'
# Kalau muncul "admin" → FAIL
```

### 2.5 WP_DEBUG Enabled

```php
define('WP_DEBUG', true);  // JANGAN di production!
```

Debug bisa nampilin **stack trace**, **SQL error**, **file path** — informasi
berharga untuk attacker.

### 2.6 Directory Browsing Enabled

```apache
Options +Indexes  // JANGAN!
```

Coba akses `https://domain.ac.id/wp-content/uploads/` — kalau muncul daftar file → FAIL.

**Di lab:** `shared-hosting.conf` baris 2: `Options Indexes FollowSymLinks`
→ **ini menyebabkan directory listing aktif.**

### 2.7 Backup Files di Webroot

```bash
# Contoh: admin membuat backup sebelum edit wp-config.php
cp wp-config.php wp-config.php.bak  # BERBAHAYA!
# File .bak tidak dieksekusi PHP → bisa dibaca sebagai text
```

### 2.8 Tidak Ada Security/Firewall Plugin

No Wordfence, Sucuri, Defender, atau All-in-One WP Security.

> **Ini adalah alasan utama SEO Cloaking sukses terjadi.**
> Security plugin bisa mendeteksi perubahan `index.php`, brute force,
> dan file anomali.

---
> **Catatan:** Bagian 2 menjelaskan 8 risiko umum WordPress (referensi artikel Wazuh/OWASP).
> Policy yang **benar-benar aktif di lab ini** adalah 12 check pada Bagian 3
> (9 check dasar + 3 check mitigasi PHP2Shell 100009–100011).

---

## 3. 12 SCA Checks — Breakdown Lengkap

Policy aktif: `config/wazuh_manager/shared/wordpress-hosting/sca/wordpress_hardening.yml`
(Variables: `$wp_dirs = /home/domain1.ac.id/public_html`).

| ID | Judul | Condition | Rule / Command |
|----|-------|-----------|----------------|
| 100000 | `.htaccess` permission 644 | `all` | `stat -c '%a' $wp_dirs/.htaccess -> r:644` |
| 100001 | Directory browsing disabled | `all` | `cat $wp_dirs/.htaccess -> r:Options\sAll\s\-Indexes` |
| 100002 | Core folder permissions 755 | `all` | `stat -c '%a'` pada `wp-admin`, `wp-includes`, `wp-content` → `755` |
| 100003 | `index.php` original (no cloaking) | `none` | `grep -cE 'googlebot\|security\.php\|baidu\|facebookexternalhit\|cloak' index.php -> r:^0$` |
| 100004 | `wp-config.php` no backdoor eval | `none` | `grep -cE 'eval\(\|base64_decode\|preg_replace.*e\|system\(\|exec\(' wp-config.php -> r:^0$` |
| 100005 | No `security.php` file present | `none` | `test -f $wp_dirs/security.php && echo 1 \|\| echo 0 -> r:^0$` |
| 100006 | `wp-config.php` permission 600/640 | `all` | `stat -c '%a' $wp_dirs/wp-config.php -> r:600\|640` |
| 100007 | No backup files in webroot | `none` | `ls -la $wp_dirs -> r:\.(zip\|back\|backup\|bak\|old\|previous\|sql)$` |
| 100008 | No suspicious index variants | `none` | `ls index*.php -> r:^index\.php$` |
| 100009 | No `.php` webshell in uploads | `none` | `ls wp-content/uploads/*.php -> r:\.php$` |
| 100010 | `allow_url_include = Off` | `all` | `grep allow_url_include php.ini -> r:Off` |
| 100011 | Dangerous shell functions disabled | `all` | `grep disable_functions -> r:system.*exec.*shell_exec` |

**Cara membaca `condition`:**
- `all` → **PASS** jika semua rule cocok.
- `none` → **PASS** jika **tidak ada** rule yang cocok (digunakan untuk mendeteksi artifact jahat).

### Kenapa 4 check terakhir penting untuk SEO Cloaking?
Saat skenario [`seo-cloaking.sh`](../../scripts/scenarios/seo-cloaking.sh) berjalan, ia membuat:
`index.php` (cloak engine), `security.php`, `indexx.php`, backdoor di `wp-config.php`,
dan `wp-content/uploads/.cache`. Check **100003, 100004, 100005, 100008** akan **FAIL**
dan muncul sebagai SCA alert di Dashboard — melengkapi deteksi FIM (rule 100020–100034).

---

## 4. Deploy SCA Policy — Step by Step

### 4.1 Policy File (sudah tersedia & aktif)

`config/wazuh_manager/shared/wordpress-hosting/sca/wordpress_hardening.yml`

`docker-compose.yml` me-mount policy ke **dalam group folder** manager:
`wazuh-manager:/var/ossec/etc/shared/wordpress-hosting/sca/wordpress_hardening.yml`

Wazuh otomatis mendorong semua file di group folder ke agent dan menyimpannya di
`/var/ossec/etc/shared/sca/wordpress_hardening.yml` (tanpa subfolder group).
`config/wazuh_manager/shared/wordpress-hosting/agent.conf` sudah berisi:

```xml
<sca>
  <enabled>yes</enabled>
  <scan_on_start>yes</scan_on_start>
  <interval>12h</interval>
  <policies>
    <policy>etc/shared/sca/wordpress_hardening.yml</policy>
  </policies>
</sca>
```

Semua check di policy memakai command (`c:`). Karena policy berada di
`etc/shared/`, Wazuh menganggapnya *remote policy* dan mewajibkan
`sca.remote_commands=1` di agent (default `0` membuat check berstatus `INVALID`).
`config/wazuh_agent/local_internal_options.conf` sudah di-mount ke kedua agent
untuk ini.

Agent `shared-hosting` otomatis dimasukkan ke group `wordpress-hosting` oleh
`register-agent.sh` saat pertama kali dijalankan. Jika perlu assign ulang:

```bash
docker-compose restart shared-hosting
```

> **Catatan:** `interval: 12h` berarti SCA scan ulang tiap 12 jam. Untuk eksperimen
> cepat, ubah ke `5m` di `agent.conf`, restart agent, lalu kembalikan setelah selesai.

### 4.2 Lihat Hasil di Dashboard

**Wazuh Dashboard → Security Configuration Assessment:**
- Pilih agent `shared-hosting` → policy **WordPress Shared Hosting Hardening**
- Lihat status **Pass / Fail** per check beserta remediation

**Dev Tools — Query SCA events:**
```
GET wazuh-alerts-*/_search
{
  "query": {
    "bool": {
      "filter": [
        { "term": { "rule.id": "516" } },
        { "prefix": { "data.title.keyword": "WordPress hardening" } }
      ]
    }
  }
}
```

---

## 5. Mapping SCA Checks ke Kondisi Lab Saat Ini

| ID | Check | Status Awal | Setelah `seo-cloaking.sh` |
|----|-------|-------------|---------------------------|
| 100000 | `.htaccess` permission 644 | **❌ FAIL** (file belum ada) | **❌ FAIL** |
| 100001 | Directory browsing disabled | **❌ FAIL** (`Options Indexes` aktif) | **❌ FAIL** |
| 100002 | Core folder permissions 755 | **✅ PASS** (umumnya default tar) | **✅ PASS** |
| 100003 | `index.php` no cloaking | **✅ PASS** | **❌ FAIL** (cloak engine) |
| 100004 | `wp-config.php` no backdoor | **✅ PASS** | **❌ FAIL** (Googlebot backdoor) |
| 100005 | No `security.php` | **✅ PASS** | **❌ FAIL** (konten deface) |
| 100006 | `wp-config.php` 600/640 | **❌ FAIL** (default 644) | **❌ FAIL** |
| 100007 | No backup files | **✅ PASS** | **✅ PASS** |
| 100008 | No suspicious index variants | **✅ PASS** | **❌ FAIL** (`indexx.php`) |

**Implikasi:** Condition `all` (100000, 100001, 100002, 100006) merepresentasikan
*hardening baseline* yang belum diterapkan di lab — sengaja dibiarkan agar peserta
bisa melihat FAIL lalu melakukan remediasi. Condition `none` (100003–100005, 100007,
100008) adalah **deteksi kompromi** yang berubah dari PASS ke FAIL saat serangan
SEO Cloaking dijalankan.

---

## 6. Praktikum

### Tugas 1: Verifikasi Manual

Jalankan di container **shared-hosting**:

```bash
docker exec -it shared-hosting bash
DIR=/home/domain1.ac.id/public_html

echo "=== 100000: .htaccess permission ==="
stat -c '%a' $DIR/.htaccess 2>/dev/null || echo "FILE NOT FOUND"

echo "=== 100001: Directory browsing ==="
grep -n 'Options' $DIR/.htaccess 2>/dev/null || echo "NO .htaccess"

echo "=== 100002: Core folder permissions ==="
stat -c '%a' $DIR/wp-admin $DIR/wp-includes $DIR/wp-content

echo "=== 100003: Cloaking code in index.php ==="
grep -cE 'googlebot|security\.php|baidu|cloak' $DIR/index.php

echo "=== 100004: Backdoor in wp-config.php ==="
grep -cE 'eval\(|base64_decode|system\(|exec\(' $DIR/wp-config.php

echo "=== 100005: security.php ==="
test -f $DIR/security.php && echo "PRESENT" || echo "ABSENT"

echo "=== 100006: wp-config.php permission ==="
stat -c '%a' $DIR/wp-config.php

echo "=== 100008: index variants ==="
ls index*.php
```

### Tugas 2: Jalankan Serangan & Amati Perubahan SCA

```bash
# Dari host
docker exec injector bash /scripts/scenarios/seo-cloaking.sh

# Tunggu SCA scan (atau set interval 5m di agent.conf lalu restart shared-hosting)
# Bandingkan hasil check 100003, 100004, 100005, 100008 sebelum/sesudah
```

### Tugas 3: Remediasi Hardening

```bash
DIR=/home/domain1.ac.id/public_html
chmod 644 $DIR/.htaccess
echo "Options All -Indexes" >> $DIR/.htaccess
chmod 600 $DIR/wp-config.php
rm -f $DIR/security.php $DIR/indexx.php
```

### Tugas 4: Tambah SCA Check Baru

Contoh: deteksi file `.cache` di `wp-content/uploads` (payload persistence):

```yaml
  - id: 100009
    title: "WordPress hardening: No hidden .cache payload in uploads"
    description: "File .cache di uploads digunakan sebagai payload SEO Cloaking"
    rationale: "Backdoor di wp-config.php meng-include .cache saat Googlebot berkunjung"
    remediation: "rm -f $wp_dirs/wp-content/uploads/.cache"
    condition: none
    rules:
      - c:test -f $wp_dirs/wp-content/uploads/.cache && echo 1 || echo 0 -> r:^0$
```

---

## 7. Referensi

- [Wazuh Blog: How to perform WordPress security assessment with Wazuh](https://wazuh.com/blog/how-to-perform-wordpress-security-assessment-with-wazuh/)
- [WordPress Hardening Guide](https://wordpress.org/support/article/hardening-wordpress/)
- [OWASP Top 10 Web Application Security Risks](https://owasp.org/Top10/)
- [OWASP WordPress Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Wordpress_Security_Cheat_Sheet.html)
- [Wazuh SCA Documentation](https://documentation.wazuh.com/current/user-manual/capabilities/sec-config-assessment/index.html)
- [Studi Kasus: SEO Cloaking Parasite](../docs/CASE-STUDY-SEO-CLOAKING.md)

---

## Quick Reference Card

```
┌──────────┬──────────────────────────────────────┬──────────┬─────────────────────────────────┐
│ ID       │ Check                                │ Condition│ Rule                            │
├──────────┼──────────────────────────────────────┼──────────┼─────────────────────────────────┤
│ 100000   │ .htaccess permission 644             │ all      │ stat -c '%a' .htaccess          │
│ 100001   │ Directory browsing disabled           │ all      │ cat .htaccess → -Indexes        │
│ 100002   │ Core folder permissions 755           │ all      │ stat -c '%a' wp-admin/...       │
│ 100003   │ index.php no cloaking                 │ none     │ grep googlebot/security.php     │
│ 100004   │ wp-config.php no backdoor             │ none     │ grep eval/base64_decode         │
│ 100005   │ No security.php                       │ none     │ test -f security.php            │
│ 100006   │ wp-config.php 600/640                 │ all      │ stat -c '%a' wp-config.php      │
│ 100007   │ No backup files                       │ none     │ ls -la → .bak/.zip/.sql         │
│ 100008   │ No suspicious index variants           │ none     │ ls index*.php → index.php       │
│ 100009   │ No .php webshell in uploads            │ none     │ ls uploads/*.php                │
│ 100010   │ allow_url_include = Off                │ all      │ grep allow_url_include php.ini  │
│ 100011   │ disable_functions system/exec          │ all      │ grep disable_functions          │
└──────────┴──────────────────────────────────────┴──────────┴─────────────────────────────────┘
```
