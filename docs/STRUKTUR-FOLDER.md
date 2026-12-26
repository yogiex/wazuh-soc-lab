# Struktur Folder — wazuh-soc-lab

```
wazuh-soc-lab/
├── config/
│   ├── wazuh_indexer/
│   │   ├── ingest-attack-type.json       # Contoh pipeline opsional (belum dipasang)
│   │   └── opensearch.yml                # Konfigurasi Wazuh Indexer (OpenSearch)
│   ├── wazuh_indexer_ssl_certs/          # Sertifikat SSL (di-generate, gitignored)
│   ├── wazuh_agent/
│   │   └── local_internal_options.conf   # sca & logcollector.remote_commands=1 pada agent
│   ├── wazuh_manager/
│   │   ├── local_decoder.xml             # Custom decoder Apache, Nginx, Sangfor, WAF, panel & telemetry
│   │   ├── local_rules.xml               # Custom rules 100002–100105
│   │   ├── local_internal_options.conf   # analysisd.syscollector_threads=1
│   │   ├── ossec.conf                    # Manager: syslog receiver, secure, auth, indexer
│   │   └── shared/wordpress-hosting/
│   │       ├── agent.conf                # Group config: FIM + SCA
│   │       └── sca/wordpress_hardening.yml  # SCA policy WordPress
│   └── wazuh_dashboard/
│       ├── opensearch_dashboards.yml     # Konfigurasi OpenSearch Dashboards
│       └── wazuh.yml                     # API entry (run_as: false)
├── docs/
│   ├── CASE-STUDY-SEO-CLOAKING.md        # Studi kasus & simulasi SEO Cloaking
│   ├── STRUKTUR-FOLDER.md                # Dokumen ini
│   └── SYSCOLLECTOR-LOGCOLLECTOR.md      # Detail syscollector & logcollector
│   └── screenshots/                      # Screenshot dashboard & simulasi
├── learning/                             # 15 modul query Wazuh Dashboard
│   ├── README.md
│   └── 01-discover-basics/ … 15-fileless-masquerade/
├── scripts/
│   ├── orchestrator.sh                   # Loop injector (NORMAL → ATTACK)
│   ├── orchestrator.conf                 # Timing, intensity, daftar scenario
│   ├── inject-common.sh                  # Library fungsi inject
│   └── scenarios/                        # 17 skrip skenario serangan
├── .env.example                          # Template kredensial & port
├── .github/workflows/ci.yml              # CI lint & validasi
├── docker-compose.yml                    # Orkestrasi 6 container
├── Dockerfile.injector                   # Alpine + docker-cli + netcat
├── Dockerfile.shared                     # Ubuntu + Apache + MariaDB + WP + agent
├── Dockerfile.multi-site                 # Ubuntu + Apache + agent
├── entrypoint.sh                         # Startup multi-site
├── entrypoint-wordpress.sh               # Startup shared hosting (auto DB + WP)
├── collect-telemetry.sh                  # Collector nyata ps, ss & artefak /proc (dipanggil logcollector)
├── register-agent.sh                     # Auto-register agent via Wazuh API
├── shared-hosting.conf                   # 5 VirtualHost domain*.ac.id
├── multi-site.conf                       # 6 VirtualHost labs.ac.id + subdomain
├── wazuh-agent-shared.conf               # Agent config shared hosting
├── wazuh-agent-multisite.conf            # Agent config multi-site
├── LICENSE                               # MIT License
└── README.md
```

## Ringkasan Peran

| Komponen | Peran |
|----------|-------|
| `wazuh-indexer` | Penyimpanan & pencarian alert/event (OpenSearch) |
| `wazuh-manager` | Penerima syslog UDP 1514, TCP 1514 agent, analisis decoder/rule |
| `wazuh-dashboard` | UI visualisasi & Discover (HTTPS port 5601, loopback) |
| `shared-hosting` | 5 domain WordPress + Wazuh agent (FIM via group config) |
| `multi-site` | Portal `labs.ac.id` + 5 subdomain + Wazuh agent |
| `injector` | Generator log normal & serangan otomatis tiap 30 detik |

Lihat [README.md](../README.md) untuk panduan instalasi dan konfigurasi.
