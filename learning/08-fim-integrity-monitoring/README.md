# 08 — FIM Integrity Monitoring

Query File Integrity Monitoring events: file added, modified, deleted.

## 1. Struktur FIM Event

FIM event memiliki field khusus `syscheck.*`:

```
_source
├── syscheck
│   ├── path        → Path file (/home/domain1.ac.id/public_html/shell.php)
│   ├── event       → added / modified / deleted
│   ├── size_after  → Ukuran file setelah perubahan
│   ├── perm_after  → Permission setelah perubahan
│   ├── md5_after   → MD5 hash setelah perubahan
│   ├── sha1_after  → SHA1 hash setelah perubahan
│   ├── sha256_after→ SHA256 hash setelah perubahan
│   └── uid         → User ID pemilik file
├── rule
│   ├── id          → 550 (modified), 553 (deleted), 554 (added)
│   │               → 100020 (modified), 100021 (new file), 100022 (deleted)
│   │               → 100030 (SEO Cloaking: ≥4 perubahan / 120 detik)
│   └── groups      → fim, syscheck, seo_cloaking
└── agent
    └── name        → shared-hosting
```

## 2. Cari FIM Events

**KQL — semua FIM:**
```
rule.groups : "fim"
```

**By event type:**
```
syscheck.event : "added"
syscheck.event : "modified"
syscheck.event : "deleted"
```

**Dev Tools:**
```
GET wazuh-alerts-*/_search
{
  "query": {"term": {"syscheck.event": "added"}}
}
```

## 3. Cari Webshell (new .php file)

Custom rule 100021 (child of 554 / file added) — file .php baru di webroot:

**KQL:**
```
rule.id : 100021
```

**Dev Tools — path spesifik:**
```
GET wazuh-alerts-*/_search
{
  "query": {
    "regexp": {"syscheck.path": "/home/domain.*\\.php"}
  }
}
```

**KQL — path mengandung "shell":**
```
syscheck.path : "*shell*.php"
```

## 4. Cari File Tamper

**File modified in webroot (rule 100020 / parent 550):**
```
rule.id : 100020
```

**New file created in webroot (rule 100021 / parent 554):**
```
rule.id : 100021
```

**File deleted from webroot (rule 100022 / parent 553):**
```
rule.id : 100022
```

**SEO Cloaking — multiple file changes (rule 100030):**
```
rule.id : 100030
```

**Kombinasi — semua custom FIM alert:**
```
rule.id : 100020 OR rule.id : 100021 OR rule.id : 100022 OR rule.id : 100030
```

## 5. Query by Path

**KQL:**
```
syscheck.path : "/home/domain1.ac.id/public_html/shell1.php"
syscheck.path : "*shell*"
syscheck.path : "*/wp-config.php"
syscheck.path : "*.php"
```

**Dev Tools — wildcard:**
```
GET wazuh-alerts-*/_search
{
  "query": {
    "wildcard": {"syscheck.path": "*.php"}
  }
}
```

**Regex:**
```
GET wazuh-alerts-*/_search
{
  "query": {
    "regexp": {"syscheck.path": ".*shell.*\\.php"}
  }
}
```

## 6. Query by Hash

Cari file yang specific hash-nya berubah:

**Dev Tools:**
```
GET wazuh-alerts-*/_search
{
  "query": {"term": {"syscheck.sha256_after": "abc123..."}}
}
```

## 7. Studi Kasus: Investigasi Webshell

**Tujuan:** Investigasi indikasi webshell di `domain1.ac.id`.

**Step 1 — Cari semua FIM event:**
```
rule.groups : "fim" AND data.vhost : "domain1.ac.id"
```

**Step 2 — Filter file .php baru:**
```
rule.id : 100021 AND data.vhost : "domain1.ac.id"
```

**Step 3 — Lihat detail file:**
```
GET wazuh-alerts-*/_search
{
  "query": {"term": {"rule.id": "100021"}},
  "_source": ["syscheck.path", "syscheck.event", "syscheck.size_after", "@timestamp", "agent.name"]
}
```

**Step 4 — Timeline perubahan:**
```
GET wazuh-alerts-*/_search
{
  "size": 0,
  "query": {"term": {"rule.id": "100021"}},
  "aggs": {
    "timeline": {
      "date_histogram": {"field": "@timestamp", "interval": "hour"}
    }
  }
}
```
