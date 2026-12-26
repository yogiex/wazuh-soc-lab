# 15 — Fileless & Masquerading Malware Detection

Modul ini melatih deteksi dua teknik evasion yang sering menyertai webshell / post-exploit pada shared hosting:

| Teknik | Indikator nyata | Sumber telemetri | Rule |
|--------|-----------------|------------------|------|
| **Fileless** | Executable di-unlink saat jalan (`deleted_exe`), `memfd_create`, eksekusi dari `/dev/shm`, interpreter `python -c`/`perl -e`/`php -r` + base64, `LD_PRELOAD`, outbound dari interpreter | `collect-telemetry.sh artifacts`, `processes`, `outbound`, `/var/log/soc-telemetry.log` | 100090–100094 |
| **Masquerading** | Nama proses legit (`kworker`, `sshd`, `systemd`, `apache2`) dari `/tmp` atau `/dev/shm`, ekstensi ganda (`logo.jpg.php`), file tersembunyi (`.wp-cache.php`), ELF bernama `.png` | `collect-telemetry.sh artifacts`, `processes`, Apache access log | 100100–100105 |

> Skenario: `fileless-masquerade.sh` (aktif di `scripts/orchestrator.conf`), diperluas juga di `php2shell.sh`.
> Decoder: `host-artifact` memetakan `data.artifact_type`, `data.artifact_path`, `data.proc_pid`, `data.proc_user`, `data.proc_comm`.

## 1. Deteksi Fileless Malware

**KQL — executable dihapus tapi tetap berjalan / memfd / shared memory:**
```
rule.id : "100090"
```

**KQL — payload in-memory / encoded / LD_PRELOAD:**
```
rule.id : "100091" OR rule.id : "100092"
```

**KQL — interpreter web user membuka koneksi eksternal:**
```
rule.id : "100093"
```

**KQL — seluruh indikator fileless + korelasi ≥3 dalam 120 detik:**
```
rule.groups : "fileless"
```

**Dev Tools — kronologi fileless per agent:**
```
GET wazuh-alerts-*/_search
{
  "size": 50,
  "query": {
    "bool": {
      "filter": [
        { "terms": { "rule.id": ["100090", "100091", "100092", "100093", "100094"] } },
        { "range": { "@timestamp": { "gte": "now-24h" } } }
      ]
    }
  },
  "sort": [{ "@timestamp": "asc" }],
  "_source": ["@timestamp", "agent.name", "rule.id", "rule.description", "data.artifact_type", "data.artifact_path", "data.proc_user", "data.proc_comm", "data.proc_args"]
}
```

## 2. Deteksi Masquerading Malware

**KQL — nama proses legit di path yang tidak semestinya:**
```
rule.id : "100100" OR rule.id : "100102"
```

**KQL — file tersamarkan di webroot (ekstensi ganda, dotfile, ELF):**
```
rule.id : "100101"
```

**KQL — request web ke payload `.jpg.php` / dotfile `.php`:**
```
rule.id : "100104"
```

**KQL — semua indikator masquerading:**
```
rule.groups : "masquerade"
```

**Dev Tools — agregasi tipe artefak penyamarannya:**
```
GET wazuh-alerts-*/_search
{
  "size": 0,
  "query": { "terms": { "rule.id": ["100100", "100101", "100102", "100103", "100104", "100105"] } },
  "aggs": {
    "by_artifact_type": { "terms": { "field": "data.artifact_type", "size": 20 } },
    "by_agent": { "terms": { "field": "agent.name", "size": 10 } },
    "by_path": { "terms": { "field": "data.artifact_path", "size": 20 } }
  }
}
```

## 3. Korelasi & Rantai Serangan Lengkap

| Rule | Frequency / Timeframe | Group pemicu | Makna |
|------|-----------------------|--------------|-------|
| 100058 | 3 / 120s | `php2shell,` | Eksploit PHP + webshell dari satu IP |
| 100094 | 3 / 120s | `fileless_indicator,` | ≥3 indikator fileless pada satu agent |
| 100105 | 3 / 120s | `masquerade_indicator,` | ≥3 indikator masquerading pada satu agent |

**KQL — gabungan PHP2Shell → fileless → masquerading:**
```
rule.id : ("100050" OR "100051" OR "100057" OR "100058" OR "100059" OR "100090" OR "100091" OR "100092" OR "100093" OR "100094" OR "100100" OR "100101" OR "100102" OR "100103" OR "100104" OR "100105")
```

**Urutan investigasi yang umum:**
1. `100050`/`100051` → eksploit PHP-CGI/FPM dan webshell ditulis.
2. `100104`/`100057` → webshell tersamarkan (`logo.jpg.php?cmd=id`) dieksekusi.
3. `100059`/`100092` → `www-data` menjalankan `php -r eval(base64_decode(...))`.
4. `100090`/`100091` → payload dipindah ke `memfd` / `/dev/shm`, binary asli di-unlink.
5. `100093` → interpreter membuka koneksi outbound ke C2.
6. `100100`/`100101` → proses dan file disamarkan agar bertahan (`kworker` di `/tmp`, ELF bernama `.png`).

## 4. Catatan Operasional

- Mode `artifacts` bersifat **read-only** dan ringan: membaca `/proc/<pid>/exe`, `/proc/<pid>/maps`, `stat`, serta memeriksa 4 byte pertama file di `wp-content/uploads` (`7f454c46` = ELF).
- `artifact_type` sengaja dipakai (bukan `type`) karena `type` adalah reserved word Wazuh pada `<field>`.
- Korelasi `if_matched_group` hanya menghitung rule **akhir** yang membawa group tersebut; `same_agent` dipakai untuk artefak host, `same_source_ip` untuk request web.
- Query index state pendukung: `wazuh-states-inventory-processes` (`process.name`, `process.command_line`, `process.file.path`) dan `wazuh-states-inventory-ports` (`interface.state: established`).

## 5. Referensi

- [MITRE ATT&CK T1620 — Reflective Code Loading](https://attack.mitre.org/techniques/T1620/)
- [MITRE ATT&CK T1036 — Masquerading](https://attack.mitre.org/techniques/T1036/)
- [MITRE ATT&CK T1505.003 — Web Shell](https://attack.mitre.org/techniques/T1505/003/)
- [Modul 13 — PHP2Shell & Nginx2Root](../13-php2shell-nginx2root/README.md) · [Modul 14 — Process, Panel & Outbound](../14-process-panel-outbound/README.md)
