# 13 — PHP2Shell & Nginx2Root Detection

Modul ini melatih deteksi dua rantai serangan yang sering terjadi pada shared hosting:

| Rantai | Awal | Akhir | Rule |
|--------|------|-------|------|
| **PHP2Shell** | PHP-CGI / PHP-FPM RCE (`CVE-2012-1823`, `CVE-2019-11043`) | Webshell `.php` di `wp-content/uploads` → command execution | 100050–100052, FIM 100020/100021, SCA 100009–100011 |
| **Nginx2Root** | nginx path traversal / chunked overflow (`CVE-2013-2028`) / fastcgi misconfig | `www-data` → `root` via `sudo` / `su` | 100053–100056 |

> Skenario: `php2shell.sh` dan `nginx2root.sh` (aktif di `scripts/orchestrator.conf`).

## 1. Deteksi PHP2Shell (RCE → Webshell)

**KQL — exploit string PHP-CGI/FPM di URI:**
```
rule.id : "100050"
```

**KQL — webshell di folder uploads:**
```
rule.id : "100051"
```

**KQL — semua aktivitas PHP2Shell + FIM file .php baru:**
```
rule.groups : "php2shell" OR (rule.id : "100021" AND syscheck.path : "*.php")
```

**Dev Tools — timeline PHP2Shell per attacker IP:**
```
GET wazuh-alerts-*/_search
{
  "size": 50,
  "query": {
    "bool": {
      "should": [
        { "terms": { "rule.id": ["100050", "100051", "100052", "100020", "100021"] } }
      ],
      "minimum_should_match": 1
    }
  },
  "sort": [{ "@timestamp": "asc" }],
  "_source": ["@timestamp", "rule.id", "rule.description", "data.srcip", "data.vhost", "data.uri", "syscheck.path"]
}
```

## 2. Deteksi Nginx2Root (nginx → root)

**KQL — nginx path traversal / alias / fastcgi bypass:**
```
rule.id : "100053"
```

**KQL — nginx crash / chunked overflow (CVE-2013-2028):**
```
rule.id : "100054"
```

**KQL — privilege escalation www-data → root:**
```
rule.id : "100055" OR rule.id : "100056"
```

**KQL — gabungan seluruh rantai Nginx2Root:**
```
rule.groups : "nginx2root"
```

**Dev Tools — korelasi exploit nginx & privesc dalam 30 menit:**
```
GET wazuh-alerts-*/_search
{
  "size": 100,
  "query": {
    "bool": {
      "filter": [
        { "terms": { "rule.id": ["100053", "100054", "100055", "100056"] } },
        { "range": { "@timestamp": { "gte": "now-30m" } } }
      ]
    }
  },
  "aggs": {
    "by_rule": { "terms": { "field": "rule.id", "size": 10 } },
    "by_agent": { "terms": { "field": "agent.name", "size": 10 } }
  },
  "sort": [{ "@timestamp": "asc" }]
}
```

## 3. SCA Hardening Checks (PHP2Shell mitigation)

Policy `wordpress_hardening.yml` menambahkan 3 check:

| ID | Check | Condition |
|----|-------|-----------|
| 100009 | Tidak ada `.php` di `wp-content/uploads` | `none` |
| 100010 | `allow_url_include = Off` di `php.ini` | `all` |
| 100011 | `disable_functions` memuat `system,exec,shell_exec` | `all` |

Query SCA di Discover:
```
rule.id : "516" AND data.check.id : ("100009" OR "100010" OR "100011")
```

## 4. Studi Kasus: Reconstruct Attack Chain

1. `100050` muncul → attacker mencoba `php://input` / `auto_prepend_file`.
2. `100021` + `syscheck.path : "*php2shell.php"` → webshell berhasil ditulis.
3. `100051` muncul → webshell dieksekusi (`?c=id`).
4. `100053`/`100054` muncul → probing nginx traversal / crash.
5. `100055`/`100056` muncul → `www-data` naik ke `root` (full compromise).

**KQL — ringkasan semua indikator:**
```
rule.id : ("100050" OR "100051" OR "100052" OR "100053" OR "100054" OR "100055" OR "100056")
```

## 5. Referensi

- [CVE-2012-1823 — php-cgi query string RCE](https://nvd.nist.gov/vuln/detail/CVE-2012-1823)
- [CVE-2019-11043 — PHP-FPM under nginx RCE](https://nvd.nist.gov/vuln/detail/CVE-2019-11043)
- [CVE-2013-2028 — nginx chunked encoding stack overflow](https://nvd.nist.gov/vuln/detail/CVE-2013-2028)
- [Wazuh FIM Custom Rules](https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/creating-custom-fim-rules.html)
- [Modul 08 — FIM](../08-fim-integrity-monitoring/README.md) · [Modul 12 — SCA](../12-wordpress-sca/README.md)
