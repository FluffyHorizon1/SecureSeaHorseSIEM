# SecureSeaHorse SIEM v5.1.2 -- User Manual

---

## Table of Contents

1. Introduction
2. System Requirements
3. Installation
   - 3.1 Building from Source (All Platforms)
   - 3.2 Linux Installation
   - 3.3 Windows Installation
   - 3.4 TLS Certificate Setup
4. Configuration Reference
   - 4.1 Server Configuration (server.conf)
   - 4.2 Client Configuration (client.conf)
   - 4.3 Detection Rules (rules.conf)
5. Getting Started -- First Run
6. Architecture Overview
7. Feature Reference
   - 7.1 Core Telemetry (Phases 1-3)
   - 7.2 Threat Detection (Phase 4)
   - 7.3 Threat Intelligence Feeds (Phase 5)
   - 7.4 File Integrity Monitoring (Phase 6)
   - 7.5 REST API & Web Dashboard (Phase 7)
   - 7.6 Incident Response Automation (Phase 8)
   - 7.7 Agent Fleet Management (Phase 9)
   - 7.8 Network Deep Inspection (Phase 10)
   - 7.9 Process Monitor (Phase 11)
   - 7.10 Network Connection Inventory (Phase 12)
   - 7.11 User Session & Auth Tracker (Phase 13)
   - 7.12 Software & Patch Inventory (Phase 14)
   - 7.13 Correlation Engine (Phase 15)
   - 7.14 Chimera deception ingest (off by default)
8. REST API Reference
9. Web Dashboard Guide
10. Database Setup (PostgreSQL)
11. Operational Guide
    - 11.1 Running as a Service
    - 11.2 Log Management
    - 11.3 Backup and Recovery
    - 11.4 Performance Tuning
12. Security Hardening
13. Troubleshooting
14. File Reference

---

## 1. Introduction

SecureSeaHorse is a lightweight, open-source Security Information and Event Management (SIEM) system written in C++17 with zero external runtime dependencies beyond OpenSSL. It consists of two components:

**Server** -- Receives telemetry from agents, analyzes data for threats, manages a web dashboard, and orchestrates automated incident response.

**Client Agent** -- Runs on monitored endpoints (Windows or Linux), collecting system metrics, log data, process information, network connections, user sessions, and file integrity snapshots, then securely transmitting everything to the server over mutual TLS.

Key capabilities include real-time traffic classification, threat intelligence feed matching, file integrity monitoring, process and connection inventory, user session tracking, software inventory, cross-device correlation, automated incident response with IP blocking and device quarantine, and a live web dashboard with full REST API.

---

## 2. System Requirements

### Server

| Requirement | Minimum | Recommended |
|---|---|---|
| OS | Ubuntu 20.04, RHEL 8, Windows 10 | Ubuntu 24.04, Windows Server 2022 |
| CPU | 2 cores | 4+ cores |
| RAM | 2 GB | 8 GB |
| Disk | 10 GB | 50 GB (with DB) |
| Compiler | GCC 9+ or MSVC 2019+ | GCC 13+ or MSVC 2022 |
| CMake | 3.15+ | 3.25+ |
| OpenSSL | 3.0+ | 3.0+ |
| PostgreSQL | 14+ (optional) | 16+ |

### Client Agent

| Requirement | Minimum |
|---|---|
| OS | Windows 10+, Ubuntu 18.04+, RHEL 7+ |
| CPU | 1 core |
| RAM | 256 MB |
| Disk | 50 MB |
| Network | TCP connectivity to server on port 65432 |

---

## 3. Installation

### 3.1 Building from Source (All Platforms)

The project uses CMake. The folder structure is:

```
SecureSeaHorseSIEM/
  CMakeLists.txt
  src/
    server.cpp           # Server main
    client.cpp           # Client main
    server_protocol.h    # Wire protocol (server)
    client_protocol.h    # Wire protocol (client)
    crypto_utils.h       # HMAC-SHA256, heartbeat, CRL/OCSP
    regex_engine.h       # Log analysis regex patterns
    alert_engine.h       # Threshold alerting
    db_layer.h           # PostgreSQL persistence
    traffic_classifier.h # ML-style traffic classification
    mitre_map.h          # MITRE ATT&CK technique mapping
    threat_intel.h       # IoC feed loading and matching
    fim_common.h         # FIM data structures
    fim_scanner.h        # Client-side file hashing
    fim_monitor.h        # Server-side FIM processor
    baseline_tracker.h   # Per-device file baselines
    rest_server.h        # Embedded HTTP server
    dashboard_html.h     # Web dashboard HTML/JS
    incident_response.h  # Playbook engine
    fleet_manager.h      # Device inventory
    network_inspector.h  # DNS/protocol/entropy analysis
    process_monitor.h    # Process enumeration
    connection_inventory.h # TCP/UDP connection scanner
    session_tracker.h    # User session and auth events
    software_inventory.h # Installed software enumeration
    correlation_engine.h # Cross-device event correlation
  config/
    server.conf
    client.conf
    rules.conf
    feeds/               # Threat intel CSV files
  certs/                 # TLS certificates
  scripts/               # Incident response scripts
```

**Build steps:**

```bash
cd SecureSeaHorseSIEM
mkdir build && cd build
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
# or: cmake --build . --config Release   # Windows
```

This produces two executables:
- `SeaHorseServer` (or `SeaHorseServer.exe`)
- `SeaHorseClient` (or `SeaHorseClient.exe`)

**Build options:**

```bash
cmake .. -DWITH_POSTGRESQL=OFF   # Disable PostgreSQL (CSV-only mode)
cmake .. -DCMAKE_INSTALL_PREFIX=/opt/seahorse
```

### 3.2 Linux Installation

Use the provided installer script:

```bash
# Build from source and install both server + client
sudo ./installer/install_linux.sh build

# Or install components individually
sudo ./installer/install_linux.sh server
sudo ./installer/install_linux.sh client

# Generate self-signed TLS certificates for testing
sudo ./installer/install_linux.sh certs
```

The installer creates:
- `/opt/seahorse/server/` -- Server binary, config, logs
- `/opt/seahorse/client/` -- Client binary, config, logs
- Systemd service files for both components
- A dedicated `seahorse` service user

The server unit sets `ProtectSystem=strict` and `ReadWritePaths` to
`/opt/seahorse/server/logs` and `/opt/seahorse/server/data` only. The process
can write under those two directories. A deployment `server.conf` (the copy
at `/opt/seahorse/server/config/server.conf`) must use absolute paths for
every file the server writes, so those files sit under `logs/` or `data/`.
Examples:

```ini
log_file      = /opt/seahorse/server/logs/server.log
csv_output    = /opt/seahorse/server/data/s_log.csv
alert_log     = /opt/seahorse/server/logs/alerts.log
rbac_users_db = /opt/seahorse/server/data/users.db
rbac_tenants_db = /opt/seahorse/server/data/tenants.db
rbac_audit_log  = /opt/seahorse/server/logs/audit.log
```

The unit's working directory is `/opt/seahorse/server`. A relative path such
as `server.log` is created there, and that directory is outside the two
writable paths. Certificate and rules files are read-only and may stay
relative (`certs/ca.crt`, `rules.conf`).

**Start the services:**

```bash
sudo systemctl enable --now seahorse-server
sudo systemctl enable --now seahorse-client
sudo systemctl status seahorse-server
```

### 3.3 Windows Installation

**Option A: NSIS Installer (recommended)**

1. Build the project first with Visual Studio or CMake.
2. Place `SeaHorseServer.exe` and `SeaHorseClient.exe` into a `build/` directory.
3. Run NSIS compiler: `makensis installer/installer_windows.nsi`
4. Execute the generated `SecureSeaHorseSIEM-Setup.exe`.
5. Choose which components to install (Server, Client, or both).

The installer:
- Installs to `C:\Program Files\SecureSeaHorse\`
- Creates Windows services (SeaHorseServer, SeaHorseClient)
- Adds firewall rules for ports 65432 and 8080
- Creates Start Menu shortcuts

**Option B: Manual Installation**

1. Create `C:\SeaHorse\server\` and `C:\SeaHorse\client\`
2. Copy executables and config files to the appropriate directories.
3. Register as Windows services:

```cmd
sc create SeaHorseServer binPath= "C:\SeaHorse\server\seahorse-server.exe --config C:\SeaHorse\server\server.conf" start= auto
sc create SeaHorseClient binPath= "C:\SeaHorse\client\seahorse-client.exe --config C:\SeaHorse\client\client.conf" start= auto
```

### 3.4 TLS Certificate Setup

SecureSeaHorse uses mutual TLS (mTLS). The server and each agent present a certificate signed by the same CA.

On Linux, `installer/install_linux.sh certs` keeps a CA database (`ca/serial`, `ca/index.txt`, `ca/openssl.cnf`) so a certificate can be revoked and a CRL written. Re-running `certs` reuses `ca.crt` and `ca.key` when they already exist, and it does not replace existing leaf files. A new CA is created only when those two files are missing, or when you explicitly replace them.

```bash
# Create a CA if needed, then any missing server leaf, client leaf, and initial CRL.
sudo ./installer/install_linux.sh certs

# Add DNS names and IPs, then issue a new server leaf from the same CA.
sudo SEAHORSE_SERVER_SANS="DNS:siem.example.com,IP:10.0.0.5" \
  ./installer/install_linux.sh certs reissue-server

# The default client leaf is CN=device-7001, with
# DNS:device-7001.agent.seahorse and URI:urn:seahorse:device:7001.
# mtls_device_bind=enforce reads that id. Another agent:
sudo ./installer/install_linux.sh certs issue-client device-7002

# Revoke a certificate and rewrite crl.pem.
sudo ./installer/install_linux.sh certs revoke /opt/seahorse/certs/clients/device-7002.crt

# Replace the CA. Previous files are moved aside. Agents need the new ca.crt.
sudo SEAHORSE_CERT_CONFIRM=replace-ca ./installer/install_linux.sh certs init-ca
```

The CA certificate is valid for 10 years, with `basicConstraints=CA:TRUE` and key usage `keyCertSign, cRLSign`. Leaf certificates are valid for 365 days, with `basicConstraints=CA:FALSE`. The server leaf has key usage `digitalSignature, keyEncipherment`, extended key usage `serverAuth`, and subjectAltName entries for the host name, `localhost`, `seahorse-server`, `127.0.0.1`, and any `SEAHORSE_SERVER_SANS` values. Each client leaf has key usage `digitalSignature`, extended key usage `clientAuth`, and its own common name. The default client certificate is `device-7001`, with DNS `device-7001.agent.seahorse` and URI `urn:seahorse:device:7001`, which `mtls_device_bind=enforce` accepts. `certs issue-client <name>` issues a further leaf. A name that is not `device-<id>` is not a device id.

The agent checks the server certificate against `server_ip` (an IP address). That IP has to be in the server subjectAltName. Clients that match a DNS name and do not use the common name need that DNS name in the same extension. Re-issue the server leaf from the existing CA after the names change. If `cert_pin_sha256` is set, update the pin after re-issuing the server certificate.

**Upgrading to 5.1.2.** A deployment whose agents connect to the server by an IP other than `127.0.0.1` must put that address in `SEAHORSE_SERVER_SANS` and run `certs reissue-server` after upgrading. The new leaf is signed by the current CA, so agents that already trust it keep their client certificates.

```bash
sudo SEAHORSE_SERVER_SANS="IP:10.0.0.5" \
  ./installer/install_linux.sh certs reissue-server
```

`certs` writes `crl.pem` with no revoked certificates when that file is missing. CRL checking stays off while `crl_path` is empty. Set `crl_path` to the published copy: `/opt/seahorse/server/certs/crl.pem` on the server (that directory is owned by the `seahorse` user) and `/opt/seahorse/client/certs/crl.pem` on each agent. Do not point it at `/opt/seahorse/certs/crl.pem`. That directory is mode 700 and the service user cannot read it, so the process exits at startup. If `crl_path` is set and the file is missing or is not a PEM CRL, the process exits.

The CRL's `nextUpdate` is 30 days after `certs crl`. Replace the published file before then, or every handshake fails once the CRL has expired. The server and the agent re-read the file on each new handshake, so a new `crl.pem` takes effect without a restart. Replace that file atomically. Write the new PEM to a temporary file in the same directory, then `mv` it onto `crl.pem`:

```bash
install -m 644 new-crl.pem /opt/seahorse/server/certs/crl.pem.tmp
mv -f /opt/seahorse/server/certs/crl.pem.tmp /opt/seahorse/server/certs/crl.pem
```

Use the same pattern for `/opt/seahorse/client/certs/crl.pem` on each agent. A handshake reads the whole file. An in-place overwrite (`cp` onto the live path, or a write that truncates it) can be observed half-written, and that handshake then fails. A connection that is already up keeps the CRL it saw at its handshake until it reconnects. `certs revoke` updates `crl.pem` and the published copies when those directories already exist.

**Place certificates:**

| File | Server Location | Client Location |
|---|---|---|
| `ca.crt` | `certs/ca.crt` | `certs/ca.crt` |
| `server.crt` | `certs/server.crt` | -- |
| `server.key` | `certs/server.key` | -- |
| `client.crt` | -- | `certs/client.crt` |
| `client.key` | -- | `certs/client.key` |
| `crl.pem` | `crl_path` (optional) | `crl_path` (optional) |

Keep `ca.key` on the CA host only. Do not delete `ca/serial` or `ca/index.txt`.

**OpenSSL 3 (including Windows), equivalent layout:** create `ca/newcerts`, an empty `ca/index.txt`, `ca/index.txt.attr` containing `unique_subject = no`, `ca/serial` containing `1000`, and `ca/crlnumber` containing `1000`. Put the CA key and certificate next to that directory. If `ca.key` and `ca.crt` already exist, do not generate a new root. Sign leaves with `openssl ca -batch -config ca/openssl.cnf` and these extensions:

| Certificate | basicConstraints | keyUsage | extendedKeyUsage | subjectAltName |
|---|---|---|---|---|
| CA | critical, CA:TRUE | critical, keyCertSign, cRLSign | -- | -- |
| Server | critical, CA:FALSE | critical, digitalSignature, keyEncipherment | serverAuth | DNS and IP names agents use |
| Client | critical, CA:FALSE | critical, digitalSignature | clientAuth | `device-<id>.agent.seahorse` and `urn:seahorse:device:<id>` when the CN is `device-<id>`; otherwise the CN as a DNS name |

`openssl ca -gencrl -out crl.pem -config ca/openssl.cnf` writes the CRL. `openssl ca -revoke <cert> -config ca/openssl.cnf` revokes one. The Linux installer runs these steps and records a certificate that is not yet in `index.txt` before revoking it.

---

## 4. Configuration Reference

### 4.1 Server Configuration (server.conf)

All settings use `key = value` format. The parser keeps the text before the
first `#` on each line and drops the rest, so a `#` anywhere in a value
truncates that value. A line whose first non-space character is `#` is a
comment. Put a comment on its own line when a password, token, or path must
contain a `#`.

#### Network & TLS

| Key | Default | Description |
|---|---|---|
| `port` | `65432` | Port for mTLS agent connections |
| `server_crt` | `certs/server.crt` | Server TLS certificate |
| `server_key` | `certs/server.key` | Server TLS private key |
| `ca_path` | `certs/ca.crt` | CA certificate for client verification |
| `crl_path` | *(empty)* | PEM CRL under `server/certs/`, readable by the service user. Empty skips checking. If set, startup fails when the file cannot be loaded. The file is re-read on each handshake. Replace it before `nextUpdate` (30 days) by writing a temporary file in the same directory and renaming it onto `crl.pem`. |
| `mtls_device_bind` | `enforce` (shipped value). The same value is used when the key is absent or unrecognised. Only `enforce`, `warn`, and `off` are accepted. | Bind payload `device_id` to the client cert. `enforce` drops mismatches and certs with no device id. `warn` and `off` are explicit opt-outs for a fleet that is still reissuing certificates: both log a startup WARN that binding is not enforced. A certificate that is not bound is logged at WARN when the connection opens (CN and peer address). `warn` still ingests and logs every unbound claim. `off` trusts the payload. Set the key back to `enforce` after reissue. |

#### Phase 3: Wire authentication

| Key | Default | Description |
|---|---|---|
| `hmac_enabled` | `true` | Derive a TLS session HMAC and require it on every protocol v2 packet, including zero-length payloads. If derivation fails the connection is dropped (no CRC fallback) |
| `allow_protocol_v1` | `false` | Accept CRC-only protocol v1. Off by default: a v1 header drops the connection. Set `true` only for legacy agents; this is a downgrade and is not HMAC. It does not keep a session open when `hmac_enabled` is on and key derivation fails |
| `connection_timeout_s` | `120` | Seconds with no agent message before the connection is closed |

#### Thread Pool

| Key | Default | Description |
|---|---|---|
| `pool_min` | `2` | Minimum worker threads |
| `pool_max` | `32` | Maximum worker threads |

#### PostgreSQL (Optional)

| Key | Default | Description |
|---|---|---|
| `db_enabled` | `true` | Enable PostgreSQL persistence (falls back to CSV) |
| `db_host` | `127.0.0.1` | Database host |
| `db_port` | `5432` | Database port |
| `db_name` | `seahorse` | Database name |
| `db_user` | `seahorse` | Database user |
| `db_pass` | _(empty)_ | Database password |

#### Phase 4: Traffic Classification

| Key | Default | Description |
|---|---|---|
| `classifier_enabled` | `true` | Enable traffic classification engine |

#### Phase 5: Threat Intelligence

| Key | Default | Description |
|---|---|---|
| `threat_intel_enabled` | `true` | Enable IoC feed matching |
| `feeds_dir` | `feeds` | Directory containing CSV feed files |
| `feeds_reload_interval_s` | `300` | Reload interval in seconds |

#### Phase 6: FIM (Server-side)

| Key | Default | Description |
|---|---|---|
| `fim_enabled` | `true` | Enable server-side FIM processing |
| `fim_default_severity` | `medium` | Default severity for FIM alerts |

#### Phase 7: REST API & Dashboard

| Key | Default | Description |
|---|---|---|
| `rest_enabled` | `true` | Enable REST API server |
| `rest_port` | `8080` | REST API port |
| `rest_bind` | `127.0.0.1` | REST API bind address (loopback default; requires strong token if non-loopback) |
| `rest_api_token` | _(empty)_ | Bearer token for API auth when RBAC is off. The API **refuses to start** with no token and no RBAC (any bind); values containing `changeme` are rejected. **Ignored when `rbac_enabled = true`** (it would bypass tenant scoping). Fresh installs must set a token or enable RBAC before the dashboard starts |
| `rest_allow_noauth` | `false` | Dev only: allow an unauthenticated API when bound to loopback with no token and RBAC off |
| `rest_cors_origin` | _(empty)_ | Allowed CORS origin (empty = same-origin only; never use `*` with tokens) |

#### Phase 8: Incident Response

| Key | Default | Description |
|---|---|---|
| `ir_enabled` | `true` | Enable automated incident response |
| `ir_webhook_url` | _(empty)_ | Webhook URL for notifications |
| `ir_script_dir` | `scripts` | Directory for response scripts |
| `ir_dry_run` | `true` | Evaluate and audit actions without blocking or quarantining anything |
| `ir_allowlist` | _(empty)_ | Comma-separated IPs and CIDRs that are never blocked. Required before dry run can be turned off |
| `ir_protected_devices` | _(empty)_ | Comma-separated device ids that are never quarantined |
| `ir_max_actions` | `20` | New blocks + quarantines allowed per window (0 = never act) |
| `ir_window_s` | `600` | Length of that window in seconds |
| `ir_max_block_s` | `86400` | Longest lifetime of any block |
| `ir_kill_switch_file` | `data/ir_kill_switch` | While this file exists, all blocks are dropped and new ones refused. Must be writable by the server, or the engine stays in dry run |
| `blocklist_signing_key` | _(empty)_ | Phase 37: Ed25519 private key (PEM, no passphrase) that signs the blocklist for agents. Empty: agents get no list |
| `feed_block_sources` | _(empty)_ | Phase 38: feeds whose IPs and CIDRs become block rules, by file name without `.csv` |
| `feed_block_min_severity` | `high` | Lowest severity that becomes a rule |
| `feed_block_max_entries` | `5000` | A feed with more entries gives no rules |
| `feed_block_max_age_h` | `72` | A feed file older than this gives no rules |

#### Phase 9: Fleet Management

| Key | Default | Description |
|---|---|---|
| `fleet_enabled` | `true` | Enable fleet management |
| `fleet_stale_s` | `300` | Seconds before device is "stale" |
| `fleet_offline_s` | `900` | Seconds before device is "offline" |

#### Phase 10: Network Deep Inspection

| Key | Default | Description |
|---|---|---|
| `inspector_enabled` | `true` | Enable network deep inspection |
| `inspect_dns` | `true` | DNS tunneling/DGA detection |
| `inspect_protocol` | `true` | Protocol anomaly detection |
| `inspect_connections` | `true` | Connection state analysis |
| `inspect_entropy` | `true` | Payload entropy analysis |

#### Phase 15: Correlation Engine

| Key | Default | Description |
|---|---|---|
| `correlation_enabled` | `true` | Enable cross-device correlation |

#### RBAC login throttle (`POST /api/auth/login`)

Failed logins are counted per username and per client IP. Reaching the limit inside the window locks that key (HTTP `429` with `Retry-After`); the check runs before password hashing. The client IP is the direct peer unless `rest_trusted_proxies` is set (see below). Behind an unlisted reverse proxy all clients share the proxy's IP, so keep the per-IP limit well above the per-user limit.

| Key | Default | Description |
|---|---|---|
| `login_max_failures` | `5` | Failures per username inside the window before lockout (`0` disables) |
| `login_ip_max_failures` | `30` | Failures per client IP inside the window before lockout (`0` disables) |
| `login_window_s` | `300` | Sliding window for counting failures |
| `login_lockout_s` | `300` | Lockout duration |
| `rest_trusted_proxies` | _(empty)_ | Comma-separated IPv4 addresses of reverse proxies whose `X-Forwarded-For` may be honoured. Empty (default) = the header is always ignored. When the direct peer is in this list, the right-most untrusted address in the chain is used as the client IP; a spoofed `X-Forwarded-For` from any other peer is ignored. Hostnames and CIDR ranges are rejected. |

### 4.2 Client Configuration (client.conf)

#### Connection

| Key | Default | Description |
|---|---|---|
| `server_ip` | `127.0.0.1` | Server hostname or IP |
| `port` | `65432` | Server TLS port |
| `device_id` | `7001` | Unique device ID. Must match the client certificate (see §3.4) when the server uses `mtls_device_bind=enforce` |
| `client_crt` | `certs/client.crt` | Client TLS certificate |
| `client_key` | `certs/client.key` | Client TLS private key |
| `ca_path` | `certs/ca.crt` | CA certificate for server verification |
| `crl_path` | *(empty)* | PEM CRL under `client/certs/`. Empty skips checking. If set, the agent exits when the file cannot be loaded. The file is re-read on each handshake. Replace it before `nextUpdate` (30 days) by writing a temporary file in the same directory and renaming it onto `crl.pem`. |

#### Telemetry

| Key | Default | Description |
|---|---|---|
| `report_interval_s` | `30` | Telemetry report interval in seconds |
| `heartbeat_interval_s` | `15` | Heartbeat interval |
| `heartbeat_timeout_s` | `45` | Heartbeat timeout before reconnect |

#### Log Collection

| Key | Default | Description |
|---|---|---|
| `log_source` | `/var/log/syslog` | Log file to monitor (Linux) |
| `log_read_lines` | `100` | Lines to read per cycle |

#### Phase 37: Blocklist Enforcer (Client-side, dry run only)

| Key | Default | Description |
|---|---|---|
| `enforcer_enabled` | `false` | Fetch the signed blocklist and log what would be blocked. Never changes the firewall |
| `enforcer_pubkey` | `certs/blocklist.pub` | Public half (PEM) of the server's `blocklist_signing_key` |
| `enforcer_allowlist` | _(empty)_ | Comma-separated IPs and CIDRs this agent must never block |
| `enforcer_poll_s` | `30` | Seconds between requests (5 to 3600) |

#### Phase 6: FIM (Client-side)

| Key | Default | Description |
|---|---|---|
| `fim_enabled` | `true` | Enable file integrity scanning |
| `fim_scan_interval_s` | `300` | FIM scan interval |
| `fim_watch_paths` | `/etc,/usr/bin` | Comma-separated paths to monitor |
| `fim_max_file_size` | `10485760` | Max file size to hash (10MB) |
| `fim_max_files` | `50000` | Max files per scan |

#### Phase 11: Process Monitor

| Key | Default | Description |
|---|---|---|
| `process_monitor_enabled` | `true` | Enable process scanning |
| `process_scan_interval_s` | `60` | Process scan interval |
| `process_track_cmdline` | `true` | Capture command line arguments |

#### Phase 12: Connection Inventory

| Key | Default | Description |
|---|---|---|
| `connection_monitor_enabled` | `true` | Enable connection scanning |
| `connection_scan_interval_s` | `60` | Connection scan interval |

#### Phase 13: Session & Auth Tracker

| Key | Default | Description |
|---|---|---|
| `session_tracker_enabled` | `true` | Enable session tracking |
| `session_scan_interval_s` | `60` | Session scan interval |

#### Phase 14: Software Inventory

| Key | Default | Description |
|---|---|---|
| `software_inventory_enabled` | `true` | Enable software scanning |
| `software_scan_interval_s` | `3600` | Software scan interval (1 hour) |

### 4.3 Detection Rules (rules.conf)

The rules.conf file defines regex-based log analysis patterns for the alert engine. Each rule has the format:

```
[rule_name]
pattern = <regex pattern>
severity = low|medium|high|critical
description = Human-readable description
threshold = <count>         # Optional: trigger only after N matches
window_seconds = <seconds>  # Optional: time window for threshold
```

Example rules:

```
[ssh_brute_force]
pattern = Failed password for .* from .* port
severity = high
description = SSH brute force attempt
threshold = 5
window_seconds = 300

[root_login]
pattern = session opened for user root
severity = medium
description = Root login detected
```

---

## 5. Getting Started -- First Run

**Step 1: Generate certificates**

```bash
cd SecureSeaHorseSIEM
sudo ./installer/install_linux.sh certs
# Or generate manually (see Section 3.4)
```

**Step 2: Configure the server**

Edit `server/config/server.conf`. At minimum, verify the TLS certificate paths are correct. Change the REST API token:

```ini
rest_api_token = your-secret-token-here
```

**Step 3: Start the server**

```bash
./build/server/SeaHorseServer --config server/config/server.conf
```

You should see startup output:

```
=== SecureSeaHorse Server v5.1.2 starting ===
[INFO] Traffic Classifier: ENABLED | 6 categories loaded
[INFO] Threat Intel: ENABLED | 0 IoCs loaded
[INFO] FIM Monitor: ENABLED
[INFO] REST API: ENABLED on port 8080
[INFO] Incident Response: ENABLED | 7 playbooks loaded
[INFO] Fleet Manager: ENABLED | stale=300s offline=900s
[INFO] Network Inspector: ENABLED
[INFO] Correlation Engine: ENABLED | 7 rules loaded
[INFO] Listening on 0.0.0.0:65432 (TLS)
```

**Step 4: Configure the client**

Edit `client/config/client.conf`. Set the server address:

```ini
server_ip = 192.168.1.100      # Your server IP
device_id = 7001                # Unique per agent
```

**Step 5: Start the client**

```bash
./build/client/SeaHorseClient --config client/config/client.conf
```

**Step 6: Open the dashboard**

Navigate to `http://127.0.0.1:8080/` in a web browser. Enter your API token to log in. The dashboard will show live data once agents connect.

---

## 6. Architecture Overview

```
Monitored Endpoints                     SIEM Server
+-------------------+                  +---------------------------+
| SeaHorse Client   |  mTLS (65432)     | SeaHorse Server           |
|                   | ===============> |                           |
| System Metrics    |  Binary Protocol | Thread Pool               |
| Log Collection    |                  | Protocol Handler          |
| Process Monitor   |                  |   |                       |
| Connection Scan   |                  |   +-> Traffic Classifier  |
| Session Tracker   |                  |   +-> Threat Intel Match  |
| Software Inventory|                  |   +-> FIM Monitor         |
| FIM Scanner       |                  |   +-> Network Inspector   |
| Heartbeat         |                  |   +-> Correlation Engine  |
+-------------------+                  |   +-> Incident Response   |
                                       |   +-> Fleet Manager       |
                                       |                           |
                                       | REST API (8080)           |
                                       |   +-> Web Dashboard       |
                                       |   +-> JSON Endpoints      |
                                       |                           |
                                       | PostgreSQL (optional)     |
                                       +---------------------------+
```

**Wire Protocol:** Binary V2 protocol with HMAC-SHA256 integrity verification on every packet. The HMAC key is TLS exported keying material. The label passed to `SSL_export_keying_material` is 22 bytes: `SEAHORSE_SIEM_HMAC_V1` followed by a trailing NUL (`strlen` of the text is 21). Message types: telemetry report (0x01), heartbeat (0x02), FIM report (0x03), process report (0x04), connection report (0x05), session report (0x06), software report (0x07).

**Data Flow:** Client sends telemetry at configurable intervals. Server processes each report through a pipeline of analyzers (traffic classifier, threat intel, network inspector). Detections feed into the correlation engine and incident response automation. All data is persisted to PostgreSQL (if configured) and available via the REST API.

---

## 7. Feature Reference

### 7.1 Core Telemetry (Phases 1-3)

The client collects and sends: CPU usage, RAM usage, disk usage, network I/O, OS username, hostname, IP address, and raw log lines from configured log sources. The server processes each report, stores metrics in PostgreSQL, and runs the detection pipeline.

Additional security features include HMAC-SHA256 packet integrity, heartbeat keep-alive with configurable timeout, CRL/OCSP certificate revocation checking, and exponential backoff on connection failures.

### 7.2 Threat Detection (Phase 4)

The traffic classifier analyzes telemetry for six attack categories, each with MITRE ATT&CK technique mapping:

| Category | Description | MITRE |
|---|---|---|
| Brute Force | Failed auth patterns, high connection rates | T1110 |
| C2 Beacon | Known C2 framework, DNS tunnel tool, or explicit beacon timing in logs | T1071 |
| Data Exfiltration | Abnormal outbound volume, burst transfers | T1048 |
| Port Scan | High connection count, sequential port patterns | T1046 |
| Cryptomining | Sustained high CPU, known pool connections | T1496 |
| Exploit Attempt | Shellcode patterns, buffer overflow signatures | T1203 |

Each detection includes a severity rating (low/medium/high/critical) and confidence score (0.0-1.0).

### 7.3 Threat Intelligence Feeds (Phase 5)

Place CSV files in the `config/feeds/` directory. Supported formats:

```
# type|value|severity|description|mitre_id|tags
ip|203.0.113.50|high|Known C2 server|T1071.001|apt
cidr|198.51.100.0/24|high|Hijacked netblock||drop
domain|evil-domain.xyz|critical|Malware distribution|T1566|phishing
sha256|abc123...|medium|Trojan dropper|T1059|malware
url|http://bad.com/payload|high|Exploit kit|T1190|exploit
email|attacker@evil.com|low|Phishing sender|T1566.001|phishing
```

`scripts/fetch_feeds.py` can download Spamhaus DROP and ThreatFox in this format. Feeds can also be turned into block rules for agents; see `docs/BLOCKLIST_PROTOCOL.md`.

Feeds are automatically reloaded at the configured interval (default: hourly).

### 7.4 File Integrity Monitoring (Phase 6)

The client hashes files in configured watch paths using SHA-256. On each scan, it compares against the previous baseline and reports additions, modifications, and deletions. The server processes FIM reports, assigns severity based on file location, and maps changes to MITRE ATT&CK techniques (T1547 Boot/Autostart, T1543 System Service, etc.).

### 7.5 REST API & Web Dashboard (Phase 7)

The server includes an embedded HTTP/1.1 server providing a single-page web dashboard and JSON API. See Section 8 for the full endpoint reference.

### 7.6 Incident Response Automation (Phase 8)

Seven built-in playbooks map detection events to automated response actions:

| Playbook | Trigger | Actions |
|---|---|---|
| `critical_response` | Any critical severity | Log + Block IP 1hr + Quarantine |
| `brute_force_block` | Brute force (high+) | Log + Block IP 30min |
| `c2_containment` | C2 beacon (high+) | Log + Block IP 2hr + Quarantine |
| `exfil_throttle` | Data exfiltration (high+) | Log + Rate limit (not implemented, recorded as `failed`) |
| `ioc_critical_block` | IoC match (critical) | Log + Block IP 24hr |
| `fim_critical_quarantine` | FIM (critical) | Log + Quarantine |
| `general_log` | Any medium+ | Log |

A block needs an attacker address. Brute force incidents carry one when it comes from forwarded auth logs: 5 failed logins from one address on one device within 5 minutes. sshd and Windows event 4625 are read. The traffic classifier sees no addresses, so its brute force and C2 incidents are logged, and C2 quarantines the device, but their block is `refused`.

All actions include a cooldown period to prevent action storms. The complete audit trail is available via `/api/ir/actions`.

**Blocks and quarantines are records.** The server keeps the lists; no agent or firewall enforces them yet. An agent with `enforcer_enabled` fetches the blocklist and logs what it would block (dry run only, see `docs/BLOCKLIST_PROTOCOL.md`).

**Guardrails (Phase 36).** Every action except log and webhook passes these checks first. The audit trail records the result as `done`, `dry_run`, `refused` or `failed`.

- *Dry run* is on by default. It stays on if `ir_allowlist` is empty or has an entry that does not parse, and the server logs the reason at startup.
- *Targets.* A block needs one literal remote IP address from the detection. Domains, hashes and ranges are refused, and so is the reporting device's own address. Loopback, link-local, multicast and `ir_allowlist` addresses are never blocked.
- *Blast-radius cap.* After `ir_max_actions` new blocks and quarantines in `ir_window_s`, further ones are refused and one error is logged. Extending a live block does not count.
- *Expiry.* No block lasts longer than `ir_max_block_s`. Quarantines last until an analyst releases them.
- *Kill switch.* Create the file named by `ir_kill_switch_file`, or call `POST /api/ir/kill-switch`. All blocks and quarantines are dropped within about a second and new ones are refused, across restarts, until the file is removed or the switch is released.
- *Who may do what.* With RBAC on, release of a block and engaging the switch need an analyst, and releasing the switch needs an admin. With RBAC off, which is the default, the shared API token has no roles: any holder can release a block or engage the switch, and the switch can only be released by deleting the file on the server.

### 7.7 Agent Fleet Management (Phase 9)

Every connecting agent is automatically registered in the device inventory. The fleet manager tracks hostname, IP, OS, agent version, first/last seen timestamps, and per-device threat/alert/FIM counters. Devices are classified as online (< 5min), stale (< 15min), or offline (>= 15min) based on last contact time. A health score (0.0-1.0) is computed based on connectivity freshness and threat history.

### 7.8 Network Deep Inspection (Phase 10)

Four specialized analyzers examine log content for advanced network threats:

- **DNS Analysis:** DGA domain detection (entropy + consonant ratio), DNS tunneling (subdomain depth), suspicious TLDs.
- **Protocol Anomaly:** Unusual HTTP methods, suspicious user agents, base64 payloads in URLs.
- **Connection Tracking:** SYN flood detection, RST storm identification.
- **Entropy Analysis:** Shannon entropy calculation to detect encrypted C2 channels.

### 7.9 Process Monitor (Phase 11)

The client enumerates all running processes including PID, parent PID, name, full path, command line, memory usage, and elevation status. Between scans, it detects newly started and terminated processes. A built-in suspicious process detector flags known attack tools (mimikatz, psexec, nmap, certutil, xmrig, etc.).

### 7.10 Network Connection Inventory (Phase 12)

The client scans all active TCP/UDP connections (equivalent to `netstat -an`), tracking local/remote address, port, state, and owning PID. It detects new and closed connections between scans, and flags connections to known suspicious ports (4444, 1337, 31337, 6667, etc.).

### 7.11 User Session & Auth Tracker (Phase 13)

The client enumerates active user sessions (console, RDP, SSH, TTY) and monitors authentication events including successful logins, failed logins with source IP, privilege escalation (sudo/runas), and account lockouts. On Linux, it parses `/var/log/auth.log` for SSH events and sudo commands. On Windows, it monitors WTS sessions and security event log entries.

### 7.12 Software & Patch Inventory (Phase 14)

The client enumerates all installed software with name, version, publisher, install date, and size. On Windows, it reads both 32-bit and 64-bit Uninstall registry keys. On Linux, it queries dpkg, rpm, or pacman. Between scans (default: hourly), it detects newly installed, removed, and updated packages.

### 7.13 Correlation Engine (Phase 15)

The server-side correlation engine links events across multiple devices and time windows to detect multi-stage attacks. Seven built-in correlation rules:

| Rule | Description | Scope | Window |
|---|---|---|---|
| `brute_force_then_login` | Brute force followed by successful auth | Cross-device | 10min |
| `ioc_then_exfil` | IoC match followed by data exfiltration | Single device | 15min |
| `fim_and_c2` | File modification + C2 communication | Single device | 10min |
| `multi_device_campaign` | Multiple high-severity events across devices | Cross-device | 5min |
| `privesc_suspicious_proc` | Privilege escalation + suspicious process | Single device | 5min |
| `scan_then_exploit` | Port scan followed by exploitation | Cross-device | 10min |
| `dns_tunnel_exfil` | DNS tunneling + exfiltration | Single device | 15min |

Correlated incidents are assigned IDs, tracked as active/resolved, and available via `/api/correlations`.

### 7.14 Chimera deception ingest (off by default)

`chimera_ingest_enabled` defaults to false. While it is false, agent message `0x0D` is logged as an unknown message type and is not parsed. The record order, categories, and health behaviour are in `docs/CHIMERA_INGEST.md`.

| Key | Default | Description |
|---|---|---|
| `chimera_ingest_enabled` | `false` | Parse `CHIMERA-DECEPTION/1` batches |
| `chimera_enrolment_file` | empty | Lines: `tenant sensor_id pubkey_hex [retired]` |
| `chimera_heartbeat_missed_periods` | `2` | Silence periods, 2..24. Override per tenant with `chimera_heartbeat_missed_periods_<tenant>` |
| `chimera_retired_sensors` | empty | Comma-separated `tenant/sensor_id` values that stop silence notices |

### 7.15 Syslog over TLS (off by default)

`syslog_listener_enabled` defaults to false. While it is false the server does not open TCP 6514. When it is true, the server accepts RFC 5424 on that port with mutual TLS (TLS 1.2 or newer, a client certificate from `ca_path`). The bind address defaults to `127.0.0.1`. A different address is refused unless `syslog_allow_remote` is true. Frames are RFC 6587 octet counting, with a newline-terminated frame accepted as a fallback. A frame over 64 KiB closes the connection. Each connection is limited to `syslog_max_events_per_sec` (default 500) and to `syslog_max_connections` (default 16).

The device id is taken from the collector certificate (`device-<id>.agent.seahorse`, `urn:seahorse:device:<id>`, or CN `device-<id>`). `syslog_device_id` (default 9000) is used only when that certificate has no device id. A certificate with an ambiguous or invalid device id is rejected. The hostname and app-name in the syslog header are stored as message fields and are not the device identity. Collector connections run on their own threads, capped by `syslog_max_connections`, and a handshake that does not finish is closed after 10 seconds. They do not use the agent thread pool.

UDP 514 and the CEF/LEEF forwarder are not started.

| Key | Default | Description |
|---|---|---|
| `syslog_listener_enabled` | `false` | Open the TLS listener |
| `syslog_tcp_tls_port` | `6514` | TCP port |
| `syslog_bind` | `127.0.0.1` | Bind address |
| `syslog_allow_remote` | `false` | Allow a non-loopback bind |
| `syslog_tls_cert` | `certs/syslog.crt` | Listener certificate |
| `syslog_tls_key` | `certs/syslog.key` | Listener private key |
| `syslog_max_connections` | `16` | Simultaneous collectors |
| `syslog_max_events_per_sec` | `500` | Per connection; extra messages are counted and dropped |
| `syslog_device_id` | `9000` | Fallback only when the certificate has no device id |

`/api/stats` includes `syslog_accepted`, `syslog_rejected_handshake`, `syslog_frame_too_large`, `syslog_frames_malformed`, `syslog_rate_limited`, `syslog_parse_failures`, and `syslog_refused_connections`.

---

## 8. REST API Reference

All `/api/*` endpoints require bearer token authentication:

```
Authorization: Bearer your-secret-token-here
```

| Method | Path | Description |
|---|---|---|
| `GET` | `/` | Web dashboard (no auth required) |
| `GET` | `/api/stats` | System-wide statistics |
| `GET` | `/api/threats?limit=50&device_id=N` | Threat detections |
| `GET` | `/api/ioc?limit=50&device_id=N` | IoC feed matches |
| `GET` | `/api/fim?limit=50&device_id=N` | FIM change events |
| `GET` | `/api/events?limit=50&device_id=N` | Security events |
| `GET` | `/api/devices?device_id=N` | Fleet inventory |
| `GET` | `/api/ir/actions` | IR audit trail |
| `GET` | `/api/ir/blocklist` | Blocked IPs |
| `GET` | `/api/ir/quarantined` | Quarantined device IDs |
| `GET` | `/api/ir/guardrails` | Dry-run, kill switch and cap state, and any config problems |
| `POST` | `/api/ir/release` | Release `{"ip":"..."}` or `{"device_id":N}` (analyst) |
| `POST` | `/api/ir/kill-switch` | `{"action":"engage"}` (analyst) or `{"action":"release"}` (admin; refused when RBAC is off) |
| `GET` | `/api/correlations?limit=50` | Correlated incidents |

**Example usage with curl:**

```bash
TOKEN="your-secret-token-here"

# Get system stats
curl -H "Authorization: Bearer $TOKEN" http://localhost:8080/api/stats | jq .

# Get recent threats for device 7001
curl -H "Authorization: Bearer $TOKEN" "http://localhost:8080/api/threats?device_id=7001&limit=10"

# Get fleet inventory
curl -H "Authorization: Bearer $TOKEN" http://localhost:8080/api/devices

# Get correlated incidents
curl -H "Authorization: Bearer $TOKEN" http://localhost:8080/api/correlations
```

**Stats response fields:**

```json
{
  "uptime_hours": 12,
  "total_reports": 5420,
  "total_threats": 47,
  "total_ioc_hits": 3,
  "total_fim_changes": 12,
  "ir_incidents": 15,
  "ir_actions_executed": 23,
  "ir_blocked_ips": 5,
  "ir_quarantined": 1,
  "fleet_total": 10,
  "fleet_online": 8,
  "fleet_stale": 1,
  "fleet_offline": 1,
  "net_findings": 7,
  "corr_incidents": 2,
  "corr_active": 1,
  "api_requests": 342
}
```

---

## 9. Web Dashboard Guide

Access the dashboard at `http://your-server:8080/`. On first visit, you will see a login screen asking for the API token (configured in `server.conf` as `rest_api_token`). A fresh install ships with an empty token and RBAC off, so the REST API (and dashboard) does not start until a `rest_api_token` is set or `rbac_enabled = true`. When RBAC is on, `rest_api_token` is ignored; obtain a JWT from `POST /api/auth/login` and use it as the bearer token; for throw-away local testing only, `rest_allow_noauth = true` on a loopback bind skips authentication.

The dashboard displays:

- **Top row:** 8 stat cards showing fleet status, threats, IoC hits, FIM changes, blocked IPs, network findings, IR actions, and uptime.
- **Panel 1: Recent Threats** -- Table of threat detections with severity color coding (red=critical, yellow=high, blue=medium), MITRE technique IDs, and timestamps.
- **Panel 2: IoC Matches** -- Feed matches with indicator type, value, source feed, and severity.
- **Panel 3: FIM Events** -- File integrity changes with change type highlighting (green=added, yellow=modified, red=deleted).
- **Panel 4: Security Events** -- Regex-matched log events with rule name and matched text.

The dashboard auto-refreshes every 15 seconds. A status indicator in the top-right shows connection health.

---

## 10. Database Setup (PostgreSQL)

PostgreSQL is optional but recommended for production. Without it, the server operates in CSV-only mode.

**Setup:**

```bash
sudo -u postgres createuser seahorse
sudo -u postgres createdb seahorse -O seahorse
sudo -u postgres psql -c "ALTER USER seahorse PASSWORD 'your-password';"
```

**Enable in server.conf:**

```ini
pg_enabled = true
pg_host = localhost
pg_port = 5432
pg_dbname = seahorse
pg_user = seahorse
pg_password = your-password
```

Tables are created automatically on first connection. The database stores telemetry, threat detections, IoC matches, FIM events, and security events with full query support via the REST API.

---

## 11. Operational Guide

### 11.1 Running as a Service

**Linux (systemd):**

```bash
sudo systemctl enable seahorse-server
sudo systemctl start seahorse-server
sudo journalctl -u seahorse-server -f     # View live logs
```

The installed server unit allows writes only under `/opt/seahorse/server/logs`
and `/opt/seahorse/server/data` (`ProtectSystem=strict` plus those two
`ReadWritePaths`). Before starting the service, set absolute paths in
`/opt/seahorse/server/config/server.conf` for `log_file`, `csv_output`,
`alert_log`, and any RBAC store files so they land in those directories.
See §3.2.

**Windows:**

```cmd
sc start SeaHorseServer
sc start SeaHorseClient
```

### 11.2 Log Management

On a host installed by `install_linux.sh`, set `log_file` to an absolute path under `/opt/seahorse/server/logs` (for example `/opt/seahorse/server/logs/server.log`). The unit can write only under `logs/` and `data/`. Logs rotate automatically. Use the `--verbose` flag for debug-level output.

### 11.3 Backup and Recovery

Back up the following:
- `config/server.conf` -- Server configuration
- `config/client.conf` -- Client configuration (on each endpoint)
- `certs/` -- TLS certificates and keys
- PostgreSQL database: `pg_dump seahorse > backup.sql`

### 11.4 Performance Tuning

For large deployments (100+ agents):

- Increase `pool_max` to match expected concurrent connections.
- Set `report_interval_s` to 60 or higher to reduce server load.
- Increase `software_scan_interval_s` to 7200 (2 hours) since software changes infrequently.
- Use PostgreSQL for persistent storage rather than CSV.
- Open file descriptor limits: `LimitNOFILE=65535` in the systemd service.

---

## 12. Security Hardening

1. **Change the default API token** in `server.conf`. Use a long, random string.
2. **Use CA-signed certificates** in production. The self-signed certs are for testing only.
3. **Restrict REST API binding.** Set `rest_bind = 127.0.0.1` if the dashboard should only be accessed locally, or use a reverse proxy (nginx/Caddy) with HTTPS.
4. **Firewall rules.** Only allow port 65432 from known agent subnets. Restrict port 8080 to admin networks.
5. **PostgreSQL.** Use a dedicated database user with minimal privileges. Enable SSL for database connections.
6. **File permissions.** Configuration files containing passwords should be mode 600. Certificate private keys should be mode 600.
7. **Service user.** Run the server as a dedicated non-root user (the Linux installer creates `seahorse`).
8. **Audit the API token.** The token is transmitted in HTTP headers. Use HTTPS (via reverse proxy) for production dashboard access.
9. **Device binding.** Leave `mtls_device_bind = enforce` (the shipped default). Set `warn` or `off` only while reissuing client certificates that have no device id, then return the key to `enforce`.
10. **Writable paths and `#` in values.** Under the installed systemd unit, files the server writes need absolute paths under `logs/` or `data/` (§3.2). The config parser truncates each value at the first `#`, so a secret or path must not contain `#`.

---

## 13. Troubleshooting

**Client cannot connect to server:**
- Verify the server is running and listening: `ss -tlnp | grep 65432`
- Check firewall rules allow port 65432
- Verify TLS certificates: `openssl s_client -connect server:65432 -cert client.crt -key client.key -CAfile ca.crt`
- Confirm `server_ip` in client.conf matches the server's address

**Dashboard shows no data:**
- Verify at least one client is connected and sending telemetry
- Check the server log for errors
- Confirm the API token in the dashboard matches `rest_api_token` in server.conf

**High CPU usage on server:**
- Reduce `inspect_entropy` if log content is large (entropy analysis is regex-heavy)
- Increase client report intervals
- Check for regex patterns in rules.conf that may cause backtracking

**Database connection failures:**
- Verify PostgreSQL is running: `systemctl status postgresql`
- Test connection: `psql -h localhost -U seahorse -d seahorse`
- Check `pg_hba.conf` allows the connection method

**FIM generating too many alerts:**
- Add frequently-changing files to `fim_exclude_ext` (e.g., `.log`, `.tmp`)
- Reduce `fim_watch_paths` to only critical directories
- Increase `fim_max_file_size` threshold

**Process monitor causing performance issues:**
- Increase `process_scan_interval_s` to 120 or 300
- Disable `process_track_cmdline` to skip command line capture

---

## 14. File Reference

### Source Files (25)

| File | Lines | Phase | Description |
|---|---|---|---|
| `server.cpp` | ~1550 | All | Server main, pipeline, REST integration |
| `client.cpp` | ~1140 | All | Client main, scanners, send functions |
| `server_protocol.h` | 331 | 1 | Server-side wire protocol + thread pool |
| `client_protocol.h` | 277 | 1 | Client-side wire protocol + backoff |
| `crypto_utils.h` | 321 | 3 | HMAC-SHA256, CRL, OCSP, heartbeat |
| `regex_engine.h` | 321 | 2 | Regex-based log analysis |
| `alert_engine.h` | 210 | 2 | Threshold alerting |
| `db_layer.h` | 703 | 2+ | PostgreSQL persistence layer |
| `traffic_classifier.h` | 641 | 4 | ML-style traffic classification |
| `mitre_map.h` | 204 | 4 | MITRE ATT&CK mappings |
| `threat_intel.h` | 699 | 5 | IoC feed engine |
| `fim_common.h` | 194 | 6 | FIM data structures |
| `fim_scanner.h` | 288 | 6 | Client-side file hashing |
| `fim_monitor.h` | 270 | 6 | Server-side FIM processor |
| `baseline_tracker.h` | 252 | 6 | Per-device baselines |
| `rest_server.h` | 557 | 7 | Embedded HTTP server |
| `dashboard_html.h` | 212 | 7 | Web dashboard |
| `incident_response.h` | 396 | 8 | Playbook engine |
| `fleet_manager.h` | 383 | 9 | Device inventory |
| `network_inspector.h` | 552 | 10 | DNS/protocol/entropy |
| `process_monitor.h` | ~350 | 11 | Process enumeration |
| `connection_inventory.h` | ~350 | 12 | Connection scanning |
| `session_tracker.h` | ~350 | 13 | Session/auth tracking |
| `software_inventory.h` | ~300 | 14 | Software inventory |
| `correlation_engine.h` | ~400 | 15 | Cross-device correlation |

### Configuration Files (3)

| File | Description |
|---|---|
| `config/server.conf` | Server settings (~177 lines) |
| `config/client.conf` | Client settings (~95 lines) |
| `config/rules.conf` | Regex detection rules |

### Installer Files (2)

| File | Description |
|---|---|
| `installer/install_linux.sh` | Linux installer (build/install/certs/uninstall) |
| `installer/installer_windows.nsi` | NSIS installer script for Windows |

---

*SecureSeaHorse SIEM v5.1.2 -- Built with C++17, OpenSSL, PostgreSQL libpq, and CMake.*
