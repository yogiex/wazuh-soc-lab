# 14 — Proses Linux, Log Panel Hosting & Outbound ESTABLISHED

Modul ini menggabungkan tiga sumber visibilitas baru di lab:

| Sumber | Mekanisme | Index / Rule |
|--------|-----------|--------------|
| Proses Linux | `syscollector` (`<processes>yes</processes>`, interval `5m`) + telemetry `PROC` dari injector | `wazuh-states-inventory-processes`, rule `100070–100073` |
| Port & koneksi outbound | `syscollector` (`<ports all="yes">yes</ports>`) + telemetry `OUTBOUND` dari injector | `wazuh-states-inventory-ports`, rule `100080–100083` |
| CyberPanel / aaPanel | `<localfile>` path nyata panel + log simulasi `/var/log/panels/*.log` | rule `100060–100064` |

> **Catatan index:** inventory dari syscollector masuk ke `wazuh-states-inventory-*`,
> **bukan** `wazuh-alerts-*`. Alert kustom dari decoder/rule masuk ke `wazuh-alerts-*`.

## 1. Inventori Proses Linux (State Index)

Buka **Discover** → index pattern `wazuh-states-inventory-processes`:

```kql
agent.name : "shared-hosting" AND process.name : "apache2"
```

```kql
process.command_line : "*xmrig*" OR process.command_line : "*bash -i*"
```

**Dev Tools — proses yang berjalan per agent:**

```
GET wazuh-states-inventory-processes/_search
{
  "size": 50,
  "query": {"term": {"agent.name": "shared-hosting"}},
  "_source": ["agent.name", "process.pid", "process.parent.pid", "process.name", "process.command_line"]
}
```

## 2. Koneksi Outbound ESTABLISHED (State Index)

`syscollector` mengambil state socket dari `/proc/net/tcp`; nilai `established`
tersimpan pada field `interface.state` di index `wazuh-states-inventory-ports`.

```kql
interface.state : "established" AND destination.ip : (*)
```

```kql
interface.state : "established" AND destination.port : (4444 OR 9001 OR 22 OR 3306)
```

**Dev Tools — koneksi outbound ke IP publik:**

```
GET wazuh-states-inventory-ports/_search
{
  "size": 50,
  "query": {
    "bool": {
      "must": [
        {"term": {"interface.state": "established"}},
        {"term": {"network.transport": "tcp"}}
      ],
      "must_not": [
        {"terms": {"destination.ip": ["127.0.0.1", "172.23.0.2"]}}
      ]
    }
  },
  "_source": ["agent.name", "source.ip", "source.port", "destination.ip", "destination.port", "interface.state", "process.name", "process.pid"]
}
```

## 3. Alert Proses Mencurigakan (`100070–100073`)

Telemetry `PROC pid=... ppid=... user=... comm=... args="..."` di-parse decoder
`linux-process` menjadi `data.proc_*`.

```kql
rule.id : ("100070" OR "100071" OR "100072" OR "100073")
```

```kql
data.proc_user : "www-data" AND data.proc_args : "*bash*"
```

| Rule | Deteksi |
|------|---------|
| `100070` | Reverse shell / `curl\|bash` / `nc -e` / `/dev/tcp/` |
| `100071` | Cryptominer (`xmrig`, `cpuminer`) & persistensi `/tmp/.cache`, `ld.so.preload` |
| `100072` | Web user (`www-data`/`apache`/`nginx`) memunculkan shell/exec |
| `100073` | Binary jaringan mencurigakan (`nc`, `ncat`, `socat`, `xmrig`) |

## 4. Alert Outbound ESTABLISHED (`100080–100083`)

Telemetry `OUTBOUND user=... srcip=... srcport=... dstip=... dstport=... state=ESTABLISHED pid=... comm=...`
di-parse decoder `outbound-established`. Sumbernya bisa berasal dari perintah nyata
`collect-telemetry.sh outbound` via `<log_format>command</log_format>` maupun
simulasi injector.

```kql
rule.id : ("100080" OR "100081" OR "100082" OR "100083")
```

```kql
data.dstport : ("4444" OR "9001" OR "1337") AND data.proc_user : "www-data"
```

| Rule | Deteksi |
|------|---------|
| `100080` | Outbound ESTABLISHED ke port C2/berisiko tinggi |
| `100081` | Web user terhubung ke IP publik (non-private) |
| `100082` | Beaconing: ≥4 koneksi outbound / 60 detik dari IP sumber sama |
| `100083` | Outbound ke port admin/DB (`22`, `23`, `3389`, `3306`, `5432`) |

## 5. Alert Panel Hosting CyberPanel / aaPanel (`100060–100064`)

```kql
rule.id : ("100060" OR "100061" OR "100062" OR "100063" OR "100064")
```

```kql
data.panel_action : ("plugin_install" OR "file_write" OR "config_edit" OR "shell_exec")
```

```kql
rule.id : "100064"
```

> **Path panel nyata** yang dipantau agent (diabaikan bila panel tidak terpasang):
> - CyberPanel: `/usr/local/lscp/logs/access.log`, `/usr/local/lscp/logs/error.log`, `/usr/local/lscp/cyberpanel/logs/access.log`
> - aaPanel: `/www/server/panel/logs/request.log`, `/www/server/panel/logs/error.log`, `/www/wwwlogs/access.log`, `/www/wwwlogs/error.log`
>
> Simulasi injector menulis ke `/var/log/panels/cyberpanel.log` dan
> `/var/log/panels/aapanel.log` dengan format `CyberPanel [panel_event=...] ...`
> / `aaPanel [panel_event=...] ...`. Bila format panel asli berbeda, sesuaikan
> regex di `config/wazuh_manager/local_decoder.xml`.

## 6. Korelasi Attack Chain

```kql
(rule.groups : "panel" OR rule.groups : "process" OR rule.groups : "outbound")
AND agent.name : "shared-hosting"
```

Urutan yang umum terlihat: `100062` (login gagal) → `100064` (brute force) →
`100063` (plugin/fileWrite di panel) → `100072` (www-data spawn shell) →
`100080`/`100081` (outbound ESTABLISHED ke C2).
