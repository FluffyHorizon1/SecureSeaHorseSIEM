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

SecureSeaHorse is a lightweight, open-source Security Information and Event Management (SIEM) system written in C++17. Its only external runtime dependencies are OpenSSL and, for the server, the PostgreSQL client library. It consists of two components:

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
| PostgreSQL client library (libpq) | 14+ | 16+ |
| PostgreSQL server | 14+ (optional) | 16+ |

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

The project uses CMake. A clone looks like this:

```
SecureSeaHorseSIEM/
  CMakeLists.txt         # Builds the server, the agent and the tests
  server/
    src/                 # Server source
    config/              # server.conf, rules.conf, sigma/
    feeds/               # Sample threat-intelligence feeds
  client/
    src/                 # Agent source
    config/              # client.conf
  installer/             # install_linux.sh
  tests/
  docs/
```

**You need:** a C++17 compiler, CMake, the OpenSSL 3 development files and, for
the server, the PostgreSQL client development files (libpq 14 or newer). On
Ubuntu 24.04: `sudo apt-get install build-essential cmake libssl-dev libpq-dev`.

**Build steps, Linux** (from the root of the clone):

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j"$(nproc)"
```

This produces `build/server/SeaHorseServer` and `build/client/SeaHorseClient`.
CMake also copies `server.conf`, `client.conf`, `rules.conf`, `sigma/` and
`feeds/` into `build/`, for a first run from there (§5).

**Windows** (Visual Studio 2022, with OpenSSL and libpq from vcpkg):

```cmd
vcpkg install openssl:x64-windows libpq:x64-windows
cmake -S . -B build -DCMAKE_TOOLCHAIN_FILE=C:\vcpkg\scripts\buildsystems\vcpkg.cmake
cmake --build build --config Release
```

The programs are then in `build\server\Release\` and `build\client\Release\`.

**Build options** (all are `ON` by default):

| Option | `OFF` leaves out |
|---|---|
| `BUILD_SERVER` | The server. A build of the agent alone does not need PostgreSQL |
| `BUILD_CLIENT` | The agent |
| `BUILD_TESTS` | The test suite |

There is no build of the server without the PostgreSQL client library. Whether
the server uses a database is decided at run time by `db_enabled` (§10). There
is no `install` target either; on Linux use the installer.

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

`build` installs the OpenSSL and PostgreSQL client development packages when
they are missing (`libssl-dev` and `libpq-dev`, or `openssl-devel` and
`libpq-devel`). The server cannot be built without the PostgreSQL client
library, even when no database is used. If either program does not build, the
script stops with an error and installs nothing.

On a host that only runs the agent, PostgreSQL is not needed:

```bash
cmake -S client -B client/build -DCMAKE_BUILD_TYPE=Release
cmake --build client/build -j"$(nproc)"
sudo ./installer/install_linux.sh client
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
writable paths.

Paths the server only reads may stay relative to that directory. The shipped
values resolve like this:

| Key | Shipped value | File or directory on an installed host |
|---|---|---|
| `ca_path`, `server_crt`, `server_key` | `certs/...` | `/opt/seahorse/server/certs/` |
| `rules_file` | `rules.conf` | `/opt/seahorse/server/config/rules.conf` |
| `feeds_dir` | `feeds` | `/opt/seahorse/server/config/feeds/` |
| `sigma_rules_dir` | `sigma` | `/opt/seahorse/server/config/sigma/` |

For the last three the installer creates the links `rules.conf`, `feeds` and
`sigma` in `/opt/seahorse/server`, each pointing into `config/`. It leaves
anything that already exists under those names alone. Up to and including
5.1.2 the links were missing and an installed server loaded none of the
three. After the upgrade the sample feeds, and any rules or indicators you added
under `config/`, take effect at the next restart, so expect alerts that were not
raised before. The server log line `Threat Intel: ENABLED` shows how many
feeds and indicators were loaded.

The sample feeds show the format; they are not a threat feed. To switch a sample
off, empty the file instead of deleting it, because the next install puts a
deleted file back:

```bash
sudo truncate -s 0 /opt/seahorse/server/config/feeds/malicious_*.csv
```

The agent unit's working directory is `/opt/seahorse/client`. The shipped
`client.conf` uses paths relative to it, so the agent reads
`/opt/seahorse/client/certs/`, logs to `/opt/seahorse/client/client.log` and
keeps its log positions in `/opt/seahorse/client/.seahorse/`.

**Upgrading an installed host:** run the same command again (`build`, or
`server`, `client` or `both` with programs that are already built). An
existing `server.conf` and `client.conf` are kept, and the new versions are
saved next to them as `server.conf.new` and `client.conf.new`. The services
may keep running. They use the old programs until they are restarted:

```bash
sudo systemctl restart seahorse-server      # on the server
sudo systemctl restart seahorse-client      # on each agent
```

Up to and including 5.1.2 the agent unit had no working directory, and the
agent ran in `/`. It started only where someone had set absolute certificate
paths. On such a host the log is `/client.log` and the positions are in
`/.seahorse/`. After the upgrade the agent uses the paths above. Without its
old position file it starts reading at the end of each log, so lines written
while it was stopped are not sent. To keep the position, move the directory
before restarting the agent:

```bash
sudo systemctl stop seahorse-client
sudo mv /.seahorse /opt/seahorse/client/.seahorse
sudo systemctl start seahorse-client
```

A `WorkingDirectory` line added by hand to the unit file is replaced on every
install, with the same value. A systemd drop-in is kept and still wins.

**Start the services:**

```bash
sudo systemctl enable --now seahorse-server seahorse-client
sudo systemctl status seahorse-server seahorse-client
```

`enable --now` returns success even when a program stops again straight away.
`status` has to say `active (running)` for both.

### 3.3 Windows Installation

The Windows programs are console programs. They do not implement the Windows
service interface, so a service registered for them directly with `sc create`
does not start: Windows waits for an answer, reports error 1053 and ends the
program. Run them in a console, or under a service wrapper: a small program,
such as WinSW or NSSM, that is the service and runs a console program for you.
No wrapper is shipped with, or tested by, this project.

**Do not use `installer/installer_windows.nsi` yet.** It is not built or tested
in CI, it registers services that cannot start for the reason above, and it
does not package the OpenSSL and libpq DLLs. It is kept in the repository as
the starting point for a supported installer.

1. Create `C:\SeaHorse\client\` with a `certs\` directory in it. For the
   server, create `C:\SeaHorse\server\` in the same way.
2. Copy the program into its directory, together with the DLLs it needs. The
   agent needs the two OpenSSL DLLs (`libssl-3-x64.dll` and
   `libcrypto-3-x64.dll`); the Windows archive of a release contains them. The
   server also needs `libpq.dll` and the DLLs that one depends on. There is no
   released Windows archive of the server; build it from source (§3.1).
3. Copy `client/config/client.conf` into the agent's directory. For the server,
   copy `server.conf`, `rules.conf` and `sigma\` from `server/config/`, and
   `server/feeds/`.
4. Copy the certificates into `certs\` (§3.4). Certificates issued by the Linux
   installer work on Windows.
5. Start the program from its own directory. The paths in the shipped
   configuration files are relative to the directory it is started from:

```cmd
cd /d C:\SeaHorse\client
SeaHorseClient.exe --config client.conf
```

```cmd
cd /d C:\SeaHorse\server
SeaHorseServer.exe --config server.conf
```

With a service wrapper, set the program, the arguments (`--config client.conf`)
and the start directory (`C:\SeaHorse\client`). Without the start directory a
service runs in `C:\Windows\System32` and finds neither its configuration nor
its certificates. Quote any path that contains a space.

Agents reach the server on TCP port 65432; allow it in the Windows firewall of
the server.

### 3.4 TLS Certificate Setup

SecureSeaHorse uses mutual TLS (mTLS). The server and each agent present a certificate signed by the same CA.

On Linux, `installer/install_linux.sh certs` keeps a CA database (`ca/serial`, `ca/index.txt`, `ca/openssl.cnf`) so a certificate can be revoked and a CRL written. Re-running `certs` reuses `ca.crt` and `ca.key` when they already exist, and it does not replace existing leaf files. A new CA is created only when those two files are missing, or when you explicitly replace them.

```bash
# Create a CA if needed, then any missing server leaf, client leaf, and initial CRL.
sudo ./installer/install_linux.sh certs

# Add DNS names and IPs, then issue a new server leaf from the same CA.
sudo SEAHORSE_SERVER_SANS="DNS:siem.example.com,IP:10.0.0.5" \
  ./installer/install_linux.sh certs reissue-server

# Issue a new certificate for this host's own agent, for example before the old
# one expires.
sudo ./installer/install_linux.sh certs reissue-client

# The default client leaf is CN=device-7001, with
# DNS:device-7001.agent.seahorse and URI:urn:seahorse:device:7001.
# mtls_device_bind=enforce reads that id. Another agent:
sudo ./installer/install_linux.sh certs issue-client device-7002

# Revoke a certificate and rewrite crl.pem.
sudo ./installer/install_linux.sh certs revoke /opt/seahorse/certs/clients/device-7002.crt

# Replace the CA. Previous files are moved aside. Agents need the new ca.crt.
sudo SEAHORSE_CERT_CONFIRM=replace-ca ./installer/install_linux.sh certs init-ca
```

The installer keeps its originals in `/opt/seahorse/certs` and copies them to `server/certs/` and `client/certs/`, where the programs read them. A certificate or key that is already in one of those two directories is replaced only by the command that says so:

| Command | Replaces the published |
|---|---|
| `certs reissue-server` | server certificate and key |
| `certs reissue-client` | client certificate and key |
| `certs init-ca` | CA certificate, both pairs, CRL |
| `certs crl`, `certs revoke` | CRL only |
| `certs`, `server`, `client`, `both`, `build` | nothing; they only fill in what is missing |

So a renewed certificate, the certificate of another device id, or a server certificate from your own CA survives upgrades and the monthly `certs crl`. The installer says which files it kept. It does not make a backup of a published key that you ask it to replace.

`certs reissue-client` takes the device id from `/opt/seahorse/client/config/client.conf` (7001 when there is no such file). For an agent on another host, run `sudo SEAHORSE_REISSUE=1 ./installer/install_linux.sh certs issue-client device-<id>` on the CA host and copy the new pair to that agent. The CA is only on the host where `certs` created it. A CA that `certs` creates on an agent host is a different one, and certificates from it are refused by the server. The installer therefore publishes nothing, and `reissue-client` and `reissue-server` stop, when the `ca.crt` in use is not the CA in `/opt/seahorse/certs`. `init-ca` asks for the confirmation shown above in that case too. A program reads its certificate when it starts, so restart it afterwards.

Nothing is renewed automatically. Every installer and `certs` run warns when a certificate in `server/certs/` or `client/certs/` has expired or has less than 30 days left, and says whether it can be renewed on this host.

The CA certificate is valid for 10 years, with `basicConstraints=CA:TRUE` and key usage `keyCertSign, cRLSign`. Leaf certificates are valid for 365 days, with `basicConstraints=CA:FALSE`. The server leaf has key usage `digitalSignature, keyEncipherment`, extended key usage `serverAuth`, and subjectAltName entries for the host name, `localhost`, `seahorse-server`, `127.0.0.1`, and any `SEAHORSE_SERVER_SANS` values. Each client leaf has key usage `digitalSignature`, extended key usage `clientAuth`, and its own common name. The default client certificate is `device-7001` (or the device id in an installed `client.conf`), with DNS `device-7001.agent.seahorse` and URI `urn:seahorse:device:7001`, which `mtls_device_bind=enforce` accepts. `certs issue-client <name>` issues a further leaf. A name that is not `device-<id>` is not a device id.

The agent checks the server certificate against `server_ip` (an IP address). That IP has to be in the server subjectAltName. Clients that match a DNS name and do not use the common name need that DNS name in the same extension. Re-issue the server leaf from the existing CA after the names change. If `cert_pin_sha256` is set, update the pin after re-issuing the server certificate.

**Upgrading to 5.1.2 (or later) from 5.1.1 or older.** Two things changed for certificates that an earlier installer issued, and both stop agents from connecting until they are dealt with:

- The old *server* certificate names no IP address. Agents check `server_ip` against the certificate, `127.0.0.1` included, and refuse it. Agents of 5.1.1 and older did so already, so a fleet that works today with an older version has a server certificate the operator made. Keep that one if it lists the address in `server_ip`; `reissue-server` would replace it.
- The old *client* certificates (`CN=seahorse-client`) carry no device id. The server now binds each session to the device id in the certificate. A `server.conf` kept from an older version has no `mtls_device_bind` line, and that means `enforce`: the server closes every session of an agent with such a certificate. The installer prints a warning when it keeps a `server.conf` like that.

Steps:

1. Install the new version on the server with `installer/install_linux.sh build`. Do not restart the service yet.
2. Issue a server certificate with every address and name the agents use. Skip this step if you keep a certificate of your own that lists them:

   ```bash
   sudo SEAHORSE_SERVER_SANS="DNS:siem.example.com,IP:10.0.0.5" \
     ./installer/install_linux.sh certs reissue-server
   ```

   It is signed by the existing CA, so the agents still trust it. If an agent sets `cert_pin_sha256`, update the pin.
3. Add this line to `/opt/seahorse/server/config/server.conf`. While it is there, the server accepts the old client certificates and trusts the device id the agent reports:

   ```ini
   mtls_device_bind = warn
   ```

4. Restart the server: `sudo systemctl restart seahorse-server`. Agents with old certificates connect again.
5. Give each agent its own certificate. The number is the `device_id` in that agent's `client.conf`:

   ```bash
   sudo ./installer/install_linux.sh certs issue-client device-7002
   ```

   Copy `/opt/seahorse/certs/clients/device-7002.crt` and `.key` to the agent as `client.crt` and `client.key` in `/opt/seahorse/client/certs/` (the key with mode 600), and restart the agent. For an agent on the server host itself, `certs reissue-client` does all of this. Agents of version 5.1.1 work with the new certificates too, so agent programs can be upgraded later.
6. While an agent still uses an old certificate, the server log keeps repeating a line with `[MTLS] unbound` and that agent's address. When no new ones appear, change the line to `mtls_device_bind = enforce` and restart the server. Do not leave it at `warn`: until then any agent can report under another agent's device id.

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
| `crl_path` | *(empty)* | PEM CRL under `server/certs/`, readable by the service user. Empty skips checking. If set, startup fails when the file cannot be loaded. The file is re-read on each handshake. Replace it before `nextUpdate` (30 days) by writing a temporary file in the same directory and renaming it onto `crl.pem`. It covers the agent port and the syslog listener (7.15). |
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
| `db_enabled` | `true` | Enable PostgreSQL persistence (§10) |
| `db_host` | `127.0.0.1` | Database host |
| `db_port` | `5432` | Database port |
| `db_name` | `seahorse` | Database name |
| `db_user` | `seahorse` | Database user |
| `db_pass` | _(empty)_ | Database password |
| `db_queue_mb` | `64` | Memory in megabytes, from 1 to 4096, for rows that wait while the database cannot take them (§10) |

#### Phase 4: Traffic Classification

| Key | Default | Description |
|---|---|---|
| `classifier_enabled` | `true` | Enable traffic classification engine |

#### Phase 5: Threat Intelligence

| Key | Default | Description |
|---|---|---|
| `threat_intel_enabled` | `true` | Enable IoC feed matching |
| `feeds_dir` | `feeds` | Directory containing CSV feed files. A relative path is relative to the server's working directory. A directory that does not exist is reported at WARN with its full path and is not created |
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
| `rest_bind` | `127.0.0.1` | REST API bind address (loopback default; requires strong token if non-loopback). An IPv4 address, or `localhost` (bound as `127.0.0.1`); any other value (a host name, `::1`, `127.1`) keeps the API down |
| `rest_api_token` | _(empty)_ | Bearer token for API auth when RBAC is off. The API **refuses to start** with no token and no RBAC (any bind); values containing `changeme` are rejected. **Ignored when `rbac_enabled = true`** (it would bypass tenant scoping). Fresh installs must set a token or enable RBAC before the dashboard starts |
| `rest_allow_noauth` | `false` | Dev only: allow an unauthenticated API when bound to loopback with no token and RBAC off |
| `rest_cors_origin` | _(empty)_ | Allowed CORS origin (empty = same-origin only; never use `*` with tokens) |

#### Phase 8: Incident Response

| Key | Default | Description |
|---|---|---|
| `ir_enabled` | `true` | Enable automated incident response |
| `ir_webhook_url` | _(empty)_ | **Not wired.** Nothing is ever sent to it; the server warns at start-up when it is set |
| `ir_script_dir` | `scripts` | **Not wired.** No script is ever run |
| `ir_dry_run` | `true` | Evaluate and audit actions without blocking or quarantining anything |
| `ir_allowlist` | _(empty)_ | Comma-separated IPs and CIDRs that are never blocked. Required before dry run can be turned off |
| `ir_protected_devices` | _(empty)_ | Comma-separated device ids that are never quarantined |
| `ir_max_actions` | `20` | New blocks + quarantines allowed per window (0 = never act) |
| `ir_window_s` | `600` | Length of that window in seconds |
| `ir_max_block_s` | `86400` | Longest lifetime of any block |
| `ir_kill_switch_file` | `ir_kill_switch` | While this file exists, all blocks are dropped and new ones refused |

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

Failed logins are counted per username and per client IP. Reaching the limit inside the window locks that key (HTTP `429` with `Retry-After`); the check runs before password hashing. An attempt counts against both limits from the moment it is let through, so simultaneous requests cannot exceed them; while attempts in progress use up a limit, further requests get `429` with `Retry-After: 1`. The client IP is the direct peer unless `rest_trusted_proxies` is set (see below). Behind an unlisted reverse proxy all clients share the proxy's IP, so keep the per-IP limit well above the per-user limit.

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
| `server_ip` | `127.0.0.1` | Server IPv4 address (not a host name). The server certificate has to list it |
| `port` | `65432` | Server TLS port |
| `device_id` | `7001` | Unique device ID. Must match the client certificate (see §3.4) when the server uses `mtls_device_bind=enforce` |
| `client_crt` | `certs/client.crt` | Client TLS certificate |
| `client_key` | `certs/client.key` | Client TLS private key |
| `ca_path` | `certs/ca.crt` | CA certificate for server verification |
| `crl_path` | *(empty)* | PEM CRL under `client/certs/`. Empty skips checking. If set, the agent exits when the file cannot be loaded. The file is re-read on each handshake. Replace it before `nextUpdate` (30 days) by writing a temporary file in the same directory and renaming it onto `crl.pem`. |

#### Telemetry

| Key | Default | Description |
|---|---|---|
| `heartbeat_interval_s` | `15` | Heartbeat interval |
| `heartbeat_timeout_s` | `45` | Heartbeat timeout before reconnect |

The agent sends a telemetry report about every 2 seconds. The interval is
fixed; there is no key for it.

#### Log Collection

| Key | Default | Description |
|---|---|---|
| `auth_log_enabled` | `true` | Collect logs. `false` also leaves the server's detection rules without any log text from this agent |
| `auth_log_state_dir` | `.seahorse` | Directory for the read positions, relative to the working directory |
| `auth_log_max_events_per_cycle` | `32` | Records per report cycle |
| `auth_log_max_bytes_per_cycle` | `262144` | Bytes per report cycle |

The files are fixed. Linux: `/var/log/auth.log` and `/var/log/secure` where they
exist, and `/var/log/syslog`, or `/var/log/messages` when there is no syslog.
Windows: the Security event log. To collect another file, have the system's
syslog daemon write it to one of these.

#### Phase 6: FIM (Client-side)

| Key | Default | Description |
|---|---|---|
| `fim_enabled` | `true` | Enable file integrity scanning |
| `fim_scan_interval_s` | `300` | FIM scan interval |
| `fim_watch_paths` | `/etc,/usr/sbin` (Linux) | Comma-separated paths to monitor |
| `fim_max_file_size` | `104857600` | Max file size to hash (100 MiB). A larger file is reported with an empty hash, see §7.4 |
| `fim_max_files` | `50000` | Max files per scan. The agent logs how many files are left out, see §7.4 |

#### Phase 11: Process Monitor

| Key | Default | Description |
|---|---|---|
| `process_monitor_enabled` | `true` | Enable process scanning |
| `process_scan_interval_s` | `60` | Process scan interval |
| `process_track_cmdline` | `true` | Capture command line arguments (Linux; at most 4 KiB each, see §7.9) |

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

`rules.conf` adds log detection rules to the built-in ones. Each rule is one line:

`name | severity | category | pattern`

- `severity` is `low`, `medium`, `high` or `critical`.
- `category` is free text. Threshold alerts count events per category, so use one that has a threshold (`auth_failure`, `brute_force`, `privilege_escalation`, `account_lockout`, `resource_exhaustion`, `crash`) where it fits.
- `pattern` is a regular expression (ECMAScript, not case-sensitive) and is the rest of the line, so it may contain `|`.

A rule with the name of a built-in rule replaces it. Lines starting with `#` are comments. There is no threshold per rule.

```
ssh_root_login    | high     | auth_failure | failed password for root from
vpn_auth_failure  | high     | auth_failure | vpn.*authentication failed for user\s+\S+
myapp_error       | medium   | app_failure  | myapp\[\d+\]:\s*(fatal|panic)
```

The file is read when the server starts. The start-up log line `Regex engine:` shows how many user rules were loaded, and a warning with the line number is logged for each line that was not. More examples are in `server/config/rules.conf`.

---

## 5. Getting Started -- First Run

This runs the server and one agent on the same Linux machine, straight from the
build directory, without installing anything and without root. To install them as
services, see §3.2.

Everything happens in `build/`, because the paths in the shipped configuration
files are relative to the directory a program is started from. Build first
(§3.1).

**Step 1: Create certificates**

From the root of the clone:

```bash
SEAHORSE_PREFIX="$PWD/build" ./installer/install_linux.sh certs
```

This writes a CA, a server certificate for `127.0.0.1` and a client certificate
for device 7001 to `build/certs/`, where the shipped configuration files look for
them. (Without `SEAHORSE_PREFIX` they go to `/opt/seahorse/certs/`, for an
installed host.)

**Step 2: Configure the server**

Edit `build/server.conf`. Set a REST API token, or the dashboard does not start,
and switch the database off unless you have set one up (§10):

```ini
rest_api_token = a-long-random-string
db_enabled = false
```

These are copies for trying things out. The next `cmake -S . -B build` puts the
shipped files back.

**Step 3: Start the server**

```bash
cd build
./server/SeaHorseServer --config server.conf
```

The output ends like this (shortened):

```
[INFO] === SecureSeaHorse Server v5.1.2 starting ===
[INFO] mTLS device bind: enforce
[INFO] PostgreSQL: disabled.
[INFO] Regex engine: 18 built-in, 0 user rules
[INFO] Threat Intel: ENABLED | 3 feeds loaded | 37 IoCs (12 IPs, 17 domains, 8 hashes) | reload every 300s | dir=feeds
[INFO] Incident Response: ENABLED | 7 playbooks loaded
[INFO] Correlation Engine: ENABLED | 7 rules loaded
[INFO] Secure mTLS Server started on Port 65432
[INFO] REST API: ENABLED on port 8080 | auth=token | dashboard at http://localhost:8080/
```

**Step 4: Configure the agent**

`build/client.conf` is ready for this machine:

```ini
server_ip = 127.0.0.1
device_id = 7001
```

For an agent on another machine, `server_ip` is the server's IPv4 address, not a
name. The server certificate has to list that address, and the agent needs a
certificate for its own `device_id`. See §3.4.

**Step 5: Start the agent**

In a second terminal:

```bash
cd build
./client/SeaHorseClient --config client.conf
```

It says `TLS Established`, and the server says `TLS session established`.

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

**Data Flow:** Client sends telemetry about every 2 seconds, and inventory and FIM reports at configurable intervals. Server processes each report through a pipeline of analyzers (traffic classifier, threat intel, network inspector). Detections feed into the correlation engine and incident response automation. All data is persisted to PostgreSQL (if configured) and available via the REST API.

---

## 7. Feature Reference

### 7.1 Core Telemetry (Phases 1-3)

The client collects and sends: CPU usage, RAM usage, disk usage, network I/O, OS username, hostname, IP address, and raw log lines from the system logs (§4.2). The server processes each report, stores metrics in PostgreSQL, and runs the detection pipeline.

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

Put feed files in the directory `feeds_dir` names; on an installed server that is `/opt/seahorse/server/config/feeds/`. Every file ending in `.csv` is read. The fields are separated by `|`, not by commas:

`type | value | severity | description | mitre_id | tags`

```
ip     | 203.0.113.50                     | high     | Known C2 server       | T1071.001 | apt
cidr   | 198.51.100.0/24                  | medium   | Scanner network       | T1046     | scan
domain | evil-domain.example              | critical | Malware distribution  | T1566     | phishing
hash   | 44d88612fea8a8f36de82e1278abb02f | medium   | EICAR test file (MD5) | T1204     | test
url    | http://bad.example/payload       | high     | Exploit kit           | T1190     | exploit
email  | attacker@evil.example            | low      | Phishing sender       | T1566.001 | phishing
```

Only `type` and `value` are required; without a severity an indicator is `high`. `ip` and `cidr` take IPv4 only. A domain also matches its subdomains. `hash` takes MD5, SHA-1 or SHA-256. Lines starting with `#` are comments. A line that cannot be used is skipped, with a warning in the server log.

Feeds are reloaded every `feeds_reload_interval_s` seconds (default 300).

### 7.4 File Integrity Monitoring (Phase 6)

The client hashes files in configured watch paths using SHA-256. On each scan, it compares against the previous baseline and reports additions, modifications, and deletions. The server processes FIM reports, assigns severity based on file location, and maps changes to MITRE ATT&CK techniques (T1547 Boot/Autostart, T1543 System Service, etc.).

The scan runs on its own thread, so telemetry, logs and heartbeats continue however long it takes. `fim_scan_interval_s` counts from the end of one scan to the start of the next. Every new connection starts a scan, because the server keeps its baseline in memory; a scan that is still running when the connection drops is finished and sent over the next one. Only regular files, and symbolic links to them, are hashed. Directories whose name starts with a dot are included, for example `/etc/skel/.ssh`.

- **File larger than `fim_max_file_size`:** reported with its size and an empty hash. A file that grows past the limit shows once as modified, with an empty new hash; later changes to it are not noticed until it is below the limit again.
- **More files than fit:** a scan holds at most `fim_max_files` files and goes to the server as one message of at most 1 MiB, which is about 8,000 files with typical paths. Files from the previous scan keep their place. New ones take what is free: first those outside directories with a leading dot, then those inside, upper levels first, so that `/root/.ssh` comes before the depths of `/root/.cache`. The agent logs a warning with the number of files that are not watched. The selection is kept in memory; after a restart of the agent it can differ, which shows as added and deleted files.

### 7.5 REST API & Web Dashboard (Phase 7)

The server includes an embedded HTTP/1.1 server providing a single-page web dashboard and JSON API. See Section 8 for the full endpoint reference.

### 7.6 Incident Response Automation (Phase 8)

Seven built-in playbooks map detection events to automated response actions:

| Playbook | Trigger | Actions |
|---|---|---|
| `critical_response` | Any critical severity | Log + Block IP 1hr + Quarantine |
| `brute_force_block` | Brute force (high+) | Log + Block IP 30min |
| `c2_containment` | C2 beacon (high+) | Log + Block IP 2hr + Quarantine |
| `exfil_throttle` | Data exfiltration (high+) | Log; the rate limit is not implemented |
| `ioc_critical_block` | IoC match (critical) | Log + Block IP 24hr |
| `fim_critical_quarantine` | FIM (critical) | Log + Quarantine |
| `general_log` | Any medium+ | Log |

Brute force, C2 beacon and data exfiltration are the traffic classifier's `bruteforce`, `c2_beaconing` and `exfiltration` detections. Playbooks match the source and category names in `server/src/event_names.h`. A classifier detection names no remote address, so the block in `brute_force_block` and `c2_containment` is refused (see *Targets* below); the quarantine acts on the reporting device.

All actions include a cooldown period to prevent action storms. The complete audit trail is available via `/api/ir/actions`.

**Blocks and quarantines are records.** The server keeps the lists; no agent or firewall enforces them yet.

**Guardrails (Phase 36).** Every action except log, webhook and rate limit passes these checks first. Webhooks, scripts and rate limits are not implemented and never count as `done`. The audit trail records the result as `done`, `dry_run`, `refused` or `failed`.

- *Dry run* is on by default. It stays on if `ir_allowlist` is empty or has an entry that does not parse, and the server logs the reason at startup.
- *Targets.* A block needs one literal remote IP address from the detection. Domains, hashes and ranges are refused, and so is the reporting device's own address. Loopback, link-local, multicast and `ir_allowlist` addresses are never blocked. A quarantine needs a device id.
- *Blast-radius cap.* After `ir_max_actions` new blocks and quarantines in `ir_window_s`, further ones are refused and one error is logged. Extending a live block does not count.
- *Expiry.* No block lasts longer than `ir_max_block_s`. Quarantines last until an analyst releases them.
- *Kill switch.* Create the file named by `ir_kill_switch_file`, or call `POST /api/ir/kill-switch`. All blocks and quarantines are dropped within about a second and new ones are refused, across restarts, until the file is removed or the switch is released.

### 7.7 Agent Fleet Management (Phase 9)

Every connecting agent is automatically registered in the device inventory. The fleet manager tracks hostname, IP, OS, agent version, first/last seen timestamps, and per-device threat/alert/FIM counters. Devices are classified as online (< 5min), stale (< 15min), or offline (>= 15min) based on last contact time. A health score (0.0-1.0) is computed based on connectivity freshness and threat history.

### 7.8 Network Deep Inspection (Phase 10)

Four specialized analyzers examine log content for advanced network threats:

- **DNS Analysis:** DGA domain detection (entropy + consonant ratio), DNS tunneling (subdomain depth), suspicious TLDs. Names are taken from the query logs of BIND (`query: name`), dnsmasq (`query[A] name`) and unbound with `log-queries` (`info: address name. A IN`), and from text such as `DNS query for name` or `lookup name`. Reverse lookups (`in-addr.arpa`, `ip6.arpa`) are ignored, and so is the reversed address in front of a blocklist name.
- **Protocol Anomaly:** Unusual HTTP methods, suspicious user agents, base64 payloads in URLs (a query parameter, `?name=` or `&name=`, with at least 40 base64 characters).
- **Connection Tracking:** SYN flood detection, RST storm identification.
- **Entropy Analysis:** Shannon entropy calculation to detect encrypted C2 channels.

### 7.9 Process Monitor (Phase 11)

The client enumerates all running processes including PID, parent PID, name, full path, command line, memory usage, and elevation status. Between scans, it detects newly started and terminated processes. A built-in suspicious process detector flags known attack tools (mimikatz, psexec, nmap, certutil, xmrig, etc.).

Command lines are collected on Linux. One longer than 4 KiB is reported as its first 3 KiB and last 1 KiB with `[... N bytes left out ...]` in between. When a report with many long command lines does not fit in one message (1 MiB), the agent sends it without command lines and logs a warning; the process list, the changes and the suspicious flags still arrive. Control characters and `|` in names and command lines are shown as spaces.

### 7.10 Network Connection Inventory (Phase 12)

The client scans all active TCP/UDP connections (equivalent to `netstat -an`), tracking local/remote address, port and state. It detects new and closed connections between scans, and flags connections to known suspicious ports (4444, 1337, 31337, 6667, etc.). On Linux it covers IPv4 and IPv6; an IPv4 peer of an IPv6 socket is shown with its plain IPv4 address under protocol `tcp6` or `udp6`. On Windows it covers IPv4 only. The owning PID is reported for TCP on Windows only; on Linux the field is always 0.

### 7.11 User Session & Auth Tracker (Phase 13)

The client enumerates active user sessions (console, RDP, SSH, TTY) and monitors authentication events including successful logins, failed logins with source IP, privilege escalation (sudo/runas), and account lockouts. On Linux, it parses `/var/log/auth.log` for SSH events and sudo commands. On Windows, it monitors WTS sessions and security event log entries.

### 7.12 Software & Patch Inventory (Phase 14)

The client enumerates all installed software with name, version, publisher, install date, and size. On Windows, it reads both 32-bit and 64-bit Uninstall registry keys. On Linux, it queries dpkg, rpm, or pacman. Between scans (default: hourly), it detects newly installed, removed, and updated packages.

### 7.13 Correlation Engine (Phase 15)

The server-side correlation engine links events across multiple devices and time windows to detect multi-stage attacks. Seven built-in correlation rules:

| Rule | Description | Scope | Window |
|---|---|---|---|
| `brute_force_then_login` | Brute force and a successful login on the same host | Single device | 10min |
| `ioc_then_exfil` | IoC match followed by data exfiltration | Single device | 15min |
| `fim_and_c2` | File modification + C2 communication | Single device | 10min |
| `multi_device_campaign` | Multiple high-severity events across devices | Cross-device | 5min |
| `privesc_suspicious_proc` | Privilege escalation + suspicious process | Single device | 5min |
| `dns_tunnel_exfil` | DNS tunneling + exfiltration | Single device | 15min |
| `auth_brute_force` | 3 failed logons from forwarded auth logs | Single device | 1min |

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

The device id is taken from the collector certificate (`device-<id>.agent.seahorse`, `urn:seahorse:device:<id>`, or CN `device-<id>`). `syslog_device_id` (default 9000) is used only when that certificate has no device id. A certificate with an ambiguous or invalid device id is rejected. The hostname and app-name in the syslog header are stored as message fields and are not the device identity. Collector connections run on their own threads and do not use the agent thread pool. A connection counts towards `syslog_max_connections` once its certificate was accepted. Before that it has 10 seconds in total to finish the handshake, however slowly it sends, and at most 32 connections can be in that state at a time; both limits are fixed. A connection over either limit is closed, logged, and counted in `syslog_refused_connections`.

The built-in rules and rules.conf are applied to each message. A hit is stored as a security event, feeds the correlation engine, and counts towards the alert thresholds under the collector's device id, so appliances behind one collector share a count. High and critical hits are also written to the server log. A hit does not start incident response by itself: the only address and device id the server has are the collector's, and `critical_response` would block and quarantine the collector.

When `crl_path` is set it applies to this listener too: a collector with a revoked certificate is refused, and as on the agent port every collector is refused once the CRL is past its `nextUpdate`. The CRL is checked when a collector connects, not while it stays connected. The listener does not start without a usable CRL.

A connection that delivers no complete message for 120 seconds is closed, and the server log says so. A collector that keeps sending stays connected; one that is quiet for longer has to reconnect before it sends again.

UDP 514 and the CEF/LEEF forwarder are not started.

| Key | Default | Description |
|---|---|---|
| `syslog_listener_enabled` | `false` | Open the TLS listener |
| `syslog_tcp_tls_port` | `6514` | TCP port |
| `syslog_bind` | `127.0.0.1` | Bind address |
| `syslog_allow_remote` | `false` | Allow a non-loopback bind |
| `syslog_tls_cert` | `certs/syslog.crt` | Listener certificate |
| `syslog_tls_key` | `certs/syslog.key` | Listener private key |
| `syslog_max_connections` | `16` | Simultaneous collectors (connections with an accepted certificate) |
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
| `POST` | `/api/ir/kill-switch` | `{"action":"engage"}` (analyst) or `{"action":"release"}` (admin) |
| `GET` | `/api/correlations?limit=50` | Correlated incidents |

`GET /api/alerts?limit=50&disposition=...` lists the alert history, `POST /api/alerts/disposition` labels an alert, `GET /api/anomalies` lists ML findings and `POST /api/hunt` runs a hunt.

**Errors:** every error is a JSON object with an `error` text.

| Status | Meaning |
|---|---|
| `400` | The request is not valid |
| `401`, `403` | Token missing, wrong or expired; role not sufficient |
| `503` | The endpoint reads from the database (`/api/threats`, `/api/ioc`, `/api/fim`, `/api/events`, `/api/alerts`, `/api/alerts/disposition`, `/api/anomalies`, `/api/hunt`) and the database is unreachable or the query failed. The reason is in the server log. An empty list `[]` with `200` means that there is nothing to show |

The server handles at most 64 API connections at a time and closes further ones without an answer. A request has to arrive completely within 10 seconds, and a client that takes no data for 10 seconds, or needs more than a minute for the answer, is disconnected. These limits are fixed.

Without a configured database (`db_enabled = false`) these endpoints answer `200` with `[]`, `/api/hunt` with the SQL it would have run, and `/api/alerts/disposition` with `503`.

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

**Hunting (`POST /api/hunt`, analyst role when RBAC is on):**

```bash
curl -H "Authorization: Bearer $TOKEN" http://localhost:8080/api/hunt \
  -d '{"query":"search threats | where severity=critical AND mitre_id~T1110 | head 20"}'
```

A hunt starts with `search` and a source, followed by any of these stages, separated by `|`: `where`, `sort FIELD [asc|desc]`, `fields A, B`, `stats count [by FIELD]`, `limit N` (or `head N`; default 50, at most 10000).

| Source | Fields |
|---|---|
| `events` | `device_id`, `timestamp_ms`, `machine_ip`, `rule_name`, `severity`, `category`, `matched_text`, `received_at` |
| `threats` | `device_id`, `timestamp_ms`, `machine_ip`, `category`, `sub_type`, `severity`, `confidence`, `mitre_id`, `mitre_name`, `mitre_tactic`, `description`, `received_at` |
| `ioc` | `device_id`, `timestamp_ms`, `machine_ip`, `ioc_type`, `ioc_value`, `severity`, `feed_source`, `matched_in`, `mitre_id`, `description`, `tags`, `received_at` |
| `fim` | `device_id`, `timestamp_ms`, `machine_ip`, `change_type`, `file_path`, `old_hash`, `new_hash`, `severity`, `mitre_id`, `description`, `received_at` |

`received_at` is the time at which the server received the row, on the clock of the database, also when the row had to wait and was stored later (§10).

The comparisons are `=`, `!=`, `>`, `<`, `>=`, `<=` and `~` (contains, text fields only). `device_id` and `timestamp_ms` take whole numbers and `confidence` a number. Within one `where`, `AND` binds more tightly than `OR`; several `where` stages must all hold, so `where A OR B | where C` means (A or B) and C. `stats count by` returns the largest groups first. A result that was cut at the limit is not marked as such. A hunt that does not parse, or that PostgreSQL refuses, is answered with `400`; for the latter the server log has the reason. Correlated incidents are not in the database: use `/api/correlations`. The login audit trail is the file set in `rbac_audit_log`.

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
  "api_requests": 342,
  "db_connected": true,
  "db_rows_lost": 0,
  "db_rows_queued": 0,
  "db_queue_used_pct": 0,
  "db_queue_oldest_s": 0
}
```

`/api/stats` always answers `200`. `db_connected` is `false` when the database is not reachable or did not answer; the figures that come from it (`total_threats`, `total_events`, `total_ioc_hits`, `total_fim_changes`) are then `0`, and `devices_online` comes from the fleet manager. `db_rows_queued` counts the rows that wait to be stored, `db_queue_used_pct` says how much of `db_queue_mb` they take up, and `db_queue_oldest_s` how long the oldest has waited; while that is more than a few seconds, the figures and lists that come from the database lag behind. `db_rows_lost` counts the rows that will never be stored, since the server started. The five `db_` fields are absent with `db_enabled = false`.

---

## 9. Web Dashboard Guide

Access the dashboard at `http://your-server:8080/`. On first visit, you will see a login screen asking for the API token (configured in `server.conf` as `rest_api_token`). A fresh install ships with an empty token and RBAC off, so the REST API (and dashboard) does not start until a `rest_api_token` is set or `rbac_enabled = true`. When RBAC is on, `rest_api_token` is ignored; obtain a JWT from `POST /api/auth/login` and use it as the bearer token; for throw-away local testing only, `rest_allow_noauth = true` on a loopback bind skips authentication.

The dashboard displays:

- **Top row:** 8 stat cards showing fleet status, threats, IoC hits, FIM changes, blocked IPs, network findings, IR actions, and uptime.
- **Panel 1: Recent Threats** -- Table of threat detections with severity color coding (red=critical, yellow=high, blue=medium), MITRE technique IDs, and timestamps.
- **Panel 2: IoC Matches** -- Feed matches with indicator type, value, source feed, and severity.
- **Panel 3: FIM Events** -- File integrity changes with change type highlighting (green=added, yellow=modified, red=deleted).
- **Panel 4: Security Events** -- Regex-matched log events with rule name and matched text.

The dashboard auto-refreshes every 15 seconds. A status indicator in the top-right shows connection health:

- **Green, "Connected"** -- the figures are current.
- **Yellow, "Database behind"** -- rows wait to be stored: after an outage, or because the database is too slow or one table cannot be written to. The tables end where it has got to (see Section 10).
- **Red, "Connection lost"** -- the server did not answer. The tables keep what was last received; the time of the last update is next to the indicator.
- **Red, "Database not connected"** -- the server answers, but could not read from its database, or reports a problem with it: new detections wait in the memory of the server (see Section 10). The cards in the top row keep their last figures.

When the token is no longer accepted, for example because an RBAC login token has expired, the login box appears again.

---

## 10. Database Setup (PostgreSQL)

PostgreSQL is optional but recommended for production. Without it (`db_enabled = false`), telemetry goes to the CSV file (`csv_output`), detections go to the server log and `alerts.log`, and the API lists and the dashboard tables stay empty.

**Setup:**

```bash
sudo -u postgres createuser seahorse
sudo -u postgres createdb seahorse -O seahorse
sudo -u postgres psql -c "ALTER USER seahorse PASSWORD 'your-password';"
```

**Enable in server.conf:**

```ini
db_enabled = true
db_host = 127.0.0.1
db_port = 5432
db_name = seahorse
db_user = seahorse
db_pass = your-password
```

The shipped file already has all of these except the password. Restart the
server. The log says `PostgreSQL: connected to ...`, or `PostgreSQL: connection
failed -- rows wait in memory until it can be reached. Set db_enabled = false if
there is none.` Otherwise the memory for waiting rows fills up for nothing.

Each value is passed to PostgreSQL as it is written, so a password may contain spaces, quotes and backslashes. Only a value that is in single quotes as a whole is read without them, with `\'` and `\\` inside for a quote and a backslash; version 5.1.2 and older needed that for a password with a space (`db_pass = 'two words'`). It may not contain `#`, which starts a comment in `server.conf` (§4.1). A further connection setting appended to `db_pass` or `db_name` (for example `sslmode=require`) is not read as a setting any more, and the server logs an error when it sees a TLS setting there. To require TLS to the database, set libpq's own variable in the environment of the server process, for example `Environment=PGSSLMODE=verify-full` in the systemd unit.

Tables and indexes are created automatically on the first successful connection, also when that happens after the server has started. The database stores telemetry, threat detections, IoC matches, FIM events, and security events with full query support via the REST API.

The server opens two connections, one for storing rows and one for API queries; allow for both in `max_connections`. A pooler in between has to be in session mode, because the server sets time limits for its sessions. If the database only becomes reachable after the server has started, the tables and indexes are checked then.

On the first start after an upgrade from 5.1.2 or older the server also builds an index on `telemetry(received_at)`. On a large table that takes a while. Agents are accepted meanwhile, and their rows wait as described below. For a table with many millions of rows, build the index before the upgrade:

```sql
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_telemetry_received ON telemetry (received_at);
```

**When the database is slow, locked or down:**

Rows wait in the memory of the server until PostgreSQL has stored them. Detection, alerts, incident response and the server log go on as usual, and no agent waits for the database, with one exception: an agent that sends faster than the database stores, a first report of thousands of changed files for example, waits for its own rows once they take up more than a quarter of the memory. When the database takes rows again, those that have waited are stored, and detections do not wait behind the rest. A restart of PostgreSQL, a failover or a locked table costs no row as long as the memory lasts.

The memory is limited by `db_queue_mb`. One megabyte holds about 4,500 telemetry rows, and every agent sends one every 2 seconds: the 64 MB of the shipped file last for about an hour and a half with 100 agents and for nine minutes with 1,000, who need about 400 MB for an hour. The memory comes on top of what the server uses otherwise, and the server keeps it afterwards for the next outage. When it is used up, the agent that takes up the most gives up its oldest rows. Mostly that is telemetry: security and FIM events count half as much as telemetry of the same size, and detections and alerts a quarter. So after a long outage every agent has the same share left, and one that floods the server pushes out its own rows and nobody else's. All syslog senders together count as one agent.

**Do not restart the SIEM server to cure a database problem.** What waits is in memory only. A server that is stopped goes on storing for up to 5 seconds if the database takes the rows; the rest is lost, and the log says how many rows that were. `db_rows_queued` in `/api/stats` shows what a restart would put at risk.

While rows wait, the API and the dashboard show what has been stored so far. The server log has these lines, and while the trouble lasts it repeats them every 30 seconds:

```
[DB] PostgreSQL connection lost (inserts): ...
[DB] PostgreSQL connection failed (inserts): ...
[DB] Rows waiting for the database: 1003 (0 % of db_queue_mb), the oldest for 20 s. ...
[DB] No rows are waiting for the database any more.
[DB] DB INSERT into fim_events has to wait: ERROR: canceling statement due to lock timeout ...
[DB] PostgreSQL has not answered an INSERT for 15 s (its process is 4711). ...
[DB] Rows not stored: 12 since the last report (10 for lack of room, 2 refused), 340 since the server started. ...
```

`Rows waiting` says how many rows PostgreSQL has stored since the line before. When it does store rows and the number of those that wait still grows, it is too slow, and a larger `db_queue_mb` only puts that off. `for lack of room` means that the memory was used up; raise `db_queue_mb` if an outage was the reason. `refused` means that PostgreSQL would not take a row, or that the connection ended every time the row was sent; the log has a line with each reason.

A row is given up when PostgreSQL refuses its values, or a constraint or a trigger does (`RAISE EXCEPTION`). When the reason can be the table, such as a missing table, column, partition or right, the rows wait for it to be put right. Only a row that fails three times while its table takes others is given up.

For monitoring, `/api/stats` has four fields. `db_queue_oldest_s` shows every kind of trouble: it stays below a few seconds while all rows are stored, and when it is more than a minute, look into the log. When `db_connected` is `false`, the database is not there or does not answer; when it is `true` and rows wait all the same, the database is too slow, or one table is locked or lacks a right. `db_queue_used_pct` at 100 means that rows are being given up, and `db_rows_lost` counts them; it starts at 0 with every start of the server.

PostgreSQL can also hang while its connection stays open: a stopped server process, storage that does not answer, or `synchronous_standby_names` naming a standby that is not there. The server then waits for the answer for as long as it takes, because a second attempt would wait in the same place and could store the rows twice. It reports `db_connected: false` after 15 seconds. When PostgreSQL answers everyone else and only this session hangs, end it with `SELECT pg_terminate_backend(4711);` and the number from the log, and the server connects again. Do not use `kill -9` for that: PostgreSQL then ends every session it has.

Up to 64 rows can be stored twice if the connection breaks just after PostgreSQL has stored them. A job that copies new rows out of the database should go by `id` and not by `received_at`, which is the time the server received the row: after an outage, rows arrive that were received before the last run of the job.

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

**Windows:** the programs run in a console or under a service wrapper. They
cannot be registered as services themselves. See §3.3.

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
- Size the server for one telemetry report from each agent about every 2 seconds. The agent has no setting for this interval.
- Increase `software_scan_interval_s` to 7200 (2 hours) since software changes infrequently.
- Use PostgreSQL for persistent storage, and set `db_queue_mb` to what an outage or a maintenance window needs (§10).
- Open file descriptor limits: `LimitNOFILE=65535` in the systemd service.

---

## 12. Security Hardening

1. **Change the default API token** in `server.conf`. Use a long, random string.
2. **Use CA-signed certificates** in production. The self-signed certs are for testing only.
3. **Restrict REST API binding.** Set `rest_bind = 127.0.0.1` if the dashboard should only be accessed locally, or use a reverse proxy (nginx/Caddy) with HTTPS.
4. **Firewall rules.** Only allow port 65432 from known agent subnets. Restrict port 8080 to admin networks.
5. **PostgreSQL.** Use a dedicated database user with minimal privileges. Enable SSL for database connections.
6. **File permissions.** Configuration files containing passwords should be mode 600. Certificate private keys should be mode 600. On Linux the server creates the RBAC store (`users.db`, `tenants.db`, `audit.log`) as mode 600, and a new `rbac/` directory as 700, owned by the account that first writes them (a later rewrite keeps the existing owner): run `--create-admin` as the account the server runs as (the installer's service user is `seahorse`), or afterwards run `chown -R seahorse:seahorse rbac` so the directory and its files, not only the files, belong to it. If `users.db` or `tenants.db` exists but the account cannot read it, the server logs an error at start-up, loads no accounts from it, and `--create-admin` refuses to run rather than replace it. Files and directories an earlier version created keep their mode until they are rewritten; run `chmod 700 rbac && chmod 600 rbac/*` once after upgrading.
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
- If the indicator is red, the figures are old; see "Database connection failures" below
- Verify at least one client is connected and sending telemetry
- Check the server log for errors
- Confirm the API token in the dashboard matches `rest_api_token` in server.conf

**High CPU usage on server:**
- Set `inspect_entropy = false` if log content is large (entropy analysis is regex-heavy)
- Increase the scan intervals in client.conf (`process_scan_interval_s`, `connection_scan_interval_s`, `session_scan_interval_s`, `fim_scan_interval_s`)
- Check for regex patterns in rules.conf that may cause backtracking

**Database connection failures:**
- Verify PostgreSQL is running: `systemctl status postgresql`
- Test connection: `psql -h localhost -U seahorse -d seahorse`
- Check `pg_hba.conf` allows the connection method
- Look for `[DB]` lines in the server log (see Section 10): `Rows waiting for the database` are stored later, `Rows not stored` counts what is missing from the database
- Do not restart the SIEM server while rows wait: they are in its memory only

**FIM generating too many alerts:**
- Add frequently-changing files to `fim_exclude_ext` (e.g., `.log`, `.tmp`)
- Reduce `fim_watch_paths` to only critical directories
- Lower `fim_max_file_size`; larger files are skipped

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
| `db_layer.h` | 703 | 2+ | PostgreSQL persistence layer, with `db_queue.h` and `db_link.h` |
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
| `server/config/server.conf` | Server settings (~177 lines) |
| `client/config/client.conf` | Client settings (~95 lines) |
| `server/config/rules.conf` | Regex detection rules |

### Installer Files (2)

| File | Description |
|---|---|
| `installer/install_linux.sh` | Linux installer (build/install/certs/uninstall) |
| `installer/installer_windows.nsi` | NSIS installer script for Windows; not supported yet (§3.3) |

---

*SecureSeaHorse SIEM v5.1.2 -- Built with C++17, OpenSSL, PostgreSQL libpq, and CMake.*
