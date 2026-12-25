# SecureSeaHorse SIEM — Threat Model (Hosted Multi-Tenant Service)

**Version:** v5.1.1 baseline (targeting v5.2+ hosted SaaS hardening)
**Date:** 2026-11-25 (hostname check and login throttle corrected 2026-12-17 against `client/src/client.cpp` and `server/src/server.cpp`)
**Methodology:** STRIDE (Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, Elevation of Privilege)
**Deployment Context:** SecureSeaHorse SIEM is still in development. This model describes the hosted multi-tenant shape the code is written toward: endpoint agents (`SeaHorseClient`) on customer networks connecting to a central or regional `SeaHorseServer`. It is not a SOC 2 attestation.

---

## 1. Scope & Architecture Overview

SecureSeaHorse SIEM comprises:
1. **Endpoint Agent (`SeaHorseClient`)**: Runs as `SYSTEM` / `root` on monitored Windows and Linux endpoints; collects telemetry, logs, FIM hashes, processes, TCP/UDP connections, user sessions, and installed software; ships protocol v2 packets over mTLS (`port 65432`).
2. **Ingest & Analysis Server (`SeaHorseServer`)**: Terminates mTLS (`OpenSSL 3.x`), dispatches telemetry across a dynamic thread pool (`pool_min`..`pool_max`) through regex/threshold alerting, traffic classifier, threat-intel IoC matcher, FIM monitor, network inspector, correlation engine, IR playbooks, and unsupervised ML anomaly detector (`ml_anomaly.h`).
3. **Control Plane / REST API & Dashboard (`rest_server.h`, `dashboard_html.h`)**: HTTP server (`port 8080`, loopback default) exposing JSON endpoints, Hunt DSL (`POST /api/hunt`), alert dispositioning (`POST /api/alerts/disposition`), and JWT auth (`/api/auth/login`, `/api/auth/me`) via `RbacManager` (`rbac.h`).
4. **Persistence Layer (`db_layer.h`)**: PostgreSQL (`libpq`) primary store with CSV fallback (`s_log.csv`), plus file-backed RBAC stores (`rbac/users.db`, `rbac/tenants.db`, `rbac/audit.log`).
5. **Planned / Unwired Subsystems (v5.2+)**: Sigma YAML engine (`sigma_engine.h`), signed agent auto-update & self-protection (`agent_updater.h`, `agent_selfprotect.h`), WebSocket live stream (`websocket_stream.h`), syslog UDP and the CEF/LEEF forwarder (the TLS listener on TCP 6514 is wired and off by default), SOAR connectors (`soar_connector.h`), USB monitor (`usb_monitor.h`), compliance reports (`report_generator.h`).

---

## 2. Crown-Jewel Assets

| Asset ID | Asset | Security Properties | Impact if Compromised |
|---|---|---|---|
| **A1** | **Customer Telemetry & Security Alerts** (`threat_detections`, `security_events`, `fim_events`, `ioc_matches`, `alert_history`, `s_log.csv`) | Confidentiality, Integrity, Tenant Isolation | Cross-tenant data leak; attacker blinds SOC or forges false incidents |
| **A2** | **mTLS PKI & Session Keys** (`ca.crt`, `server.key`, `client.key`, TLS EKM-derived HMAC keys) | Confidentiality, Authenticity | Agent impersonation, MitM telemetry injection, fleet-wide compromise |
| **A3** | **Auth Secrets & Credentials** (`rbac_jwt_secret`, `rest_api_token`, `users.db` PBKDF2 hashes, `db_pass`, `ir_webhook_url`) | Confidentiality, Integrity | Account takeover, cross-tenant admin access, DB compromise |
| **A4** | **Endpoint Agent Execution Context** (`SeaHorseClient` running as `root`/`SYSTEM`, planned `agent_updater.h` channel) | Integrity, Availability | Remote Code Execution (RCE) across all customer endpoints |
| **A5** | **Detection Rules, Feeds & ML Models** (`rules.conf`, `sigma/*.yml`, `feeds/*.csv`, `MlAnomalyDetector` state, IR playbooks) | Integrity, Availability | Detection evasion, model poisoning, destructive IR actions (IP block / host quarantine) |
| **A6** | **Audit Logs** (`rbac/audit.log`, PostgreSQL audit tables) | Integrity, Append-only Availability | Loss of forensics / non-repudiation for SOC & compliance audits |

---

## 3. Trust Boundaries

| Boundary | Description | Protocol / Interface |
|---|---|---|
| **TB1: Customer Endpoint ↔ Public Internet / SaaS Ingest** | Untrusted or potentially compromised endpoint running `SeaHorseClient` connecting to hosted `SeaHorseServer` | mTLS (`TCP/65432`), Binary Protocol v2 (HMAC-SHA256 via TLS EKM) |
| **TB2: Operator / Customer Browser / API Client ↔ REST Control Plane** | Browser, reverse proxy, or automation client calling `RestServer` | HTTP (`TCP/8080`, expected behind TLS reverse proxy) + Bearer / JWT |
| **TB3: Tenant A ↔ Tenant B (Logical Multi-Tenancy)** | Shared server process, thread pool, in-memory state (`FleetManager`, `CorrelationEngine`, `IncidentResponseEngine`, `MlAnomalyDetector`), and shared PostgreSQL DB | `RbacManager` JWT `tid` claim, `db_layer.h` SQL queries, `hunt_query.h` |
| **TB4: `SeaHorseServer` ↔ PostgreSQL & Local Disk** | Analysis server reading/writing DB, CSV fallback, `users.db`, `tenants.db`, `audit.log` | `libpq` TCP/5432, POSIX/Win32 filesystem |
| **TB5: Ingest Pipeline ↔ ML Anomaly & Detection Engines** | Telemetry & log strings entering `regex_engine`, `threat_intel`, `ml_anomaly`, and planned `sigma_engine` | In-process C++ calls |
| **TB7: Monitored Network → Network Sensor** | Every packet on the monitored network, which attackers choose, read by `seahorse-sensor` | `AF_PACKET` receive only, EVE JSON file on the sensor |
| **TB6: Build / Release Pipeline ↔ Server / Agent Update Channel** | Source repo / CI artifacts / planned `agent_updater.h` manifest & binaries pushed to customer endpoints | GitHub Actions, `updates/manifest.json`, `MSG_UPDATE_OFFER (0x08)` |

---

## 4. STRIDE Threat Analysis

### TB1: Agent ↔ Server mTLS & Wire Protocol (`port 65432`)

| Threat | Category | Existing Mitigations | Identified Gaps |
|---|---|---|---|
| Compromised agent in Tenant A spoofs `device_id` belonging to another device | **S / E** | Mutual TLS (`SSL_VERIFY_PEER \| SSL_VERIFY_FAIL_IF_NO_PEER_CERT`). After the handshake the server reads the verified peer certificate and derives `device_id` from DNS SAN, URI SAN, or CN (`mtls_identity.h`). `mtls_device_bind=enforce` (default) closes the session when the cert has no device id and drops payloads whose claimed id does not match. The claimed id is not rewritten onto the cert id. Socket `getpeername` is stored as `peer_ip` beside the agent-reported `machine_ip`. | **No cert-to-tenant binding.** The certificate carries a device id, not a `tenant_id`. Two tenants that share a CA still cannot claim each other's device ids, but REST/Hunt/DB queries are not filtered by tenant (see TB3). A stolen client key fully impersonates that one device. `mtls_device_bind=warn` or `off` restores the old trust-the-payload behaviour for migration. |
| Wire packet tampering or replay | **T** | Protocol v2 requires per-session HMAC-SHA256 on every packet, including zero-length payloads (MAC over the 11-byte header prefix). The key is derived with `SSL_export_keying_material` (`SEAHORSE_SIEM_HMAC_V1`) and compared with constant-time `CRYPTO_memcmp` (`crypto_utils.h`, `wire_auth.h`). If `hmac_enabled` is on and key derivation fails, the connection is dropped (no CRC fallback). Protocol v1 (CRC32) is rejected unless `allow_protocol_v1` is set; the default is false. | No explicit sequence-number / anti-replay counter beyond the TLS record layer. Setting `allow_protocol_v1 = true` re-opens CRC-only ingest for that process. `hmac_enabled = false` cannot check v2, so those packets are dropped. |
| Malformed telemetry causes server crash or thread exhaustion | **D** | Phase 27 `wire_parse.h` non-throwing integer parsers, `DynamicThreadPool` exception catch, `test_deserializers` regression tests | No per-IP/per-agent connection rate limit or max concurrent TLS handshake cap; `connection_timeout_s` exists, but pre-auth TLS handshake or slowloris/oversized frame flood is not bounded per tenant; no automated fuzzing in CI. |
| Client disconnect during a server write raises `SIGPIPE` and kills the process | **D** | `ignore_sigpipe()` at startup (`SIG_IGN`). POSIX `send` uses `MSG_NOSIGNAL` (`seahorse_send` in `rest_server.h`); the flag is 0 on Windows, which has no `SIGPIPE`. OpenSSL's socket BIO also passes `MSG_NOSIGNAL` on POSIX. | None for this crash. A disconnect still drops that one connection. |
| Rogue server impersonation to agent | **S / I** | The agent sets `SSL_VERIFY_PEER` in `create_client_context` (`client/src/client.cpp`) with no config switch, and calls `SSL_set1_host(ssl, server_ip)` on every connection before `SSL_connect`. `server_ip` must be an IPv4 address (`inet_pton`); that string is the name OpenSSL checks. Optional `cert_pin_sha256` (`verify_cert_pin`) and `ocsp_must_staple` exist on top of that check. | `cert_pin_sha256` is empty unless an operator sets it. `ocsp_must_staple` defaults to false; OCSP stapling itself defaults to on and soft-fails. A failed CA load is logged and the process continues, and the handshake then fails when the peer cannot be verified. There is no separate DNS hostname: the checked name is the configured IPv4 `server_ip`. |

#### Device identity mapping (`mtls_device_bind`)

The server calls `SSL_get_verify_result` and reads the peer certificate only when the result is `X509_V_OK`. The device id is the first tier below that contains a device-id name. Later tiers are not consulted (a SAN identity suppresses CN, as in RFC 6125).

| Tier | Name | Example for device 7001 |
|---|---|---|
| 1. DNS SAN | `device-<id>.agent.seahorse` (ASCII case-insensitive, one trailing dot allowed) | `device-7001.agent.seahorse` |
| 2. URI SAN | `urn:seahorse:device:<id>` (ASCII case-insensitive, no extra suffix) | `urn:seahorse:device:7001` |
| 3. Subject CN | `device-<id>`, or the DNS form above, or a bare `<id>` | `device-7001` or `7001` |

`<id>` is a decimal integer from 1 to 2147483647 with no leading zeros and no sign. Every name in the winning tier must carry the same id. A device-id-shaped name that does not parse (`device-007`, `device-2147483648`) or two different ids makes the certificate unusable (`invalid` or `ambiguous`) rather than falling through to a lower tier. Unrelated names (`CN=seahorse-client`, a normal hostname SAN) are ignored. An embedded NUL is part of the name, so `device-7001\0...` does not bind as 7001.

`server.conf` key `mtls_device_bind`:

| Value | Behaviour |
|---|---|
| `enforce` | Default, including when the key is absent. Close the session if the cert has no usable device id. Drop any payload whose claimed `device_id` is not that id. Do not rewrite the claim onto the cert id. |
| `warn` | Ingest under the claimed id and log the gap. An actual id mismatch is also inserted into `security_events` as `mtls_device_mismatch`, attributed to the certificate's device id, with the socket address in `machine_ip`. |
| `off` | Legacy: trust the claimed `device_id`. The cert is still read and the peer address is still recorded. |

**Migration.** A missing `mtls_device_bind` key means `enforce`. The shipped `server/config/server.conf` sets `enforce`. `warn` and `off` are explicit opt-outs. Certificates issued before this mapping (`CN=seahorse-client`) have no device id. With the key absent or set to `enforce`, the handshake succeeds and the session is then closed. With `warn`, those agents still ingest, and every claim is logged at WARN with the certificate CN, the socket peer address, and the device id `enforce` would have rejected. Reissue each cert so the id matches `client.conf` `device_id`, then set `enforce` again. New `install_linux.sh certs` output uses `device-7001`, matching the sample client config.

`telemetry.machine_ip` remains the address the agent put in the payload. `telemetry.peer_ip` (and `peer_ip` on `/api/devices`) is `getpeername` on the mTLS socket. They are allowed to differ; a mismatch is visible to the analyst and is not, by itself, a dropped report.

### TB2: REST API, JWT & Web Dashboard (`port 8080`)

| Threat | Category | Existing Mitigations | Identified Gaps |
|---|---|---|---|
| Unauthenticated access via empty token or reverse-proxy loopback | **S / E** | Phase 28 refuses non-loopback `rest_bind` when `rest_api_token` is empty or contains `"changeme"`; default bind is `127.0.0.1` | **Empty-token loopback bypass**: on `127.0.0.1`, `rest_server.h:483` skips auth when `api_token` is empty. Behind a reverse proxy (`nginx`/`Caddy`/sidecar) on `127.0.0.1`, external requests become unauthenticated. Also `rbac_enabled` defaults to `false`. |
| Legacy token timing oracle / weak transport | **I / S** | `rbac.h` uses `CRYPTO_memcmp` for PBKDF2 password hashes and JWT signatures, and rejects `rbac_jwt_secret` < 32 bytes or containing `"changeme"` | `rest_server.h:484` compares `rest_api_token` with `!=` (non-constant-time). `RestServer` speaks plaintext HTTP only (relies entirely on external reverse proxy for TLS). |
| Brute-force against `/api/auth/login` | **S / D** | `POST /api/auth/login` checks `FailureThrottle` before PBKDF2 (`server/src/server.cpp`, `server/src/rate_limiter.h`). Shipped defaults: 5 failures per normalised username and 30 per client IP inside 300 seconds, then a 300 second lockout (`login_max_failures`, `login_ip_max_failures`, `login_window_s`, `login_lockout_s` in `server/config/server.conf`). A lock returns HTTP 429 with `Retry-After`. A successful login clears the username key. Passwords are PBKDF2-HMAC-SHA256 in `rbac.h`. | `login_max_failures = 0` disables the throttle. Other REST routes have no equivalent limiter. `rest_trusted_proxies` is empty by default, so behind an unlisted reverse proxy every client shares the proxy IP bucket. Counters are in memory and a restart clears them. |
| Incomplete per-route RBAC & JSON injection in hand-rolled responses | **E / I / T** | `/api/alerts/disposition` and `/api/hunt` enforce `rbac_require(..., Role::ANALYST)` (`server.cpp`); `dashboard_html.h` HTML-escapes the text it takes from the API, chooses the class of a severity or change type from a fixed list, and turns the stats values into numbers (browser tests in `tests/dashboard`); `test_json_escape` tests `HttpResponse::json_escape`. `/api/auth/login`, `/api/auth/me`, `/api/ir/actions`, and `/api/ir/blocklist` call `HttpResponse::json_escape` on the string fields they insert. | **Legacy read routes lack RBAC checks**: `/api/stats`, `/api/threats`, `/api/ioc`, `/api/fim`, `/api/events`, `/api/devices`, `/api/ir/*`, `/api/correlations`, `/api/alerts`, `/api/anomalies` do not call `rbac_require()`. This correction checked the four handlers named in the mitigation column. It does not claim every other JSON builder escapes its fields. The dashboard is sent without a `Content-Security-Policy` or any other security header, and the page uses an inline script and an inline click handler. |
| Historical default credentials still active in deployments | **S / I** | `v5.1.1` removes remaining `changeme-*` examples from docs/`old/` and `server.cpp` rejects `"changeme"` substrings | Git history contains historical default strings (`changeme-seahorse-token-2026`, `changeme-generate-a-long-random-hmac-key` prior to Phase 28 / v5.1.1). Any environment seeded with older configs must rotate immediately. |

### TB3: Multi-Tenant Isolation

| Threat | Category | Existing Mitigations | Identified Gaps |
|---|---|---|---|
| Cross-tenant data access via REST or Hunt DSL | **I / E** | `RbacManager` embeds `tid` (`tenant_id`) in JWT claims (`rbac.h`); `hunt_query.h` validates table/column names against an allowlist and binds values via `$N` | **No tenant isolation enforcement in queries or in-memory engines**: `db_layer.h` tables/queries, `server.cpp` REST handlers, `FleetManager`, `CorrelationEngine`, `IncidentResponseEngine`, and `POST /api/hunt` do not filter by `claims.tenant_id`. Any authenticated user in Tenant A can read Tenant B's alerts, devices, and hunt results. Zero automated tenant-isolation tests exist. |
| Cross-tenant IR blast radius | **T / D / E** | IR engine (`incident_response.h`) tracks blocklist and quarantined `device_id`s | IR state (`blocked_ips`, `quarantined`, scripts/webhooks) is global rather than tenant-scoped; an alert or false positive in one tenant could trigger global IP blocking or shared webhook notifications. Phase 36 guardrails (`ir_guardrails.h`: dry run by default, allowlist, action cap, kill switch) limit the damage but are global too: any tenant's analyst can release a block or engage the kill switch for everyone, and one noisy tenant can use up the shared cap. |
| Forged, replayed or hostile blocklist cuts agents off | **S / T / D** | The list is off by default, signed with a dedicated Ed25519 key, and bound to one device and one request (`blocklist_wire.h`). The agent refuses reserved ranges, its own addresses, the SIEM server and its own `enforcer_allowlist`, and blocks lapse on its own clock. The enforcer only logs. | The signing key is a file on the server, so a compromised server can sign any list; only the agent's own checks limit it. Gateway and DNS addresses are protected only if the operator lists them. All agents get the same list, across tenants. |
| Poisoned or broken threat feed blocks legitimate addresses | **T / D** | Feeds block only when named in `feed_block_sources`. Internal, reserved, allowlisted and very wide entries are held back; oversized, too broad or outdated feeds give no rules (`feed_rules.h`). Agents repeat the address checks. The downloader uses HTTPS, follows no redirects and keeps the old file on any error. | Feeds are not signed by their publisher. A poisoned feed can still list up to `feed_block_max_entries` addresses that no check recognises, such as a public DNS resolver or a cloud service, unless the operator allowlists them. |

### TB4: Persistence (`db_layer.h`, `users.db`, `audit.log`) & Secrets Management

| Threat | Category | Existing Mitigations | Identified Gaps |
|---|---|---|---|
| SQL injection in dynamic queries / Hunt DSL | **T / I** | `hunt_query.h` uses strict allowlists + `$N` parameterized `PQexecParams`; `server.cpp` clamps `limit` `[1..1000]` | `hunt_statement_timeout_ms` and `hunt_row_cap` config keys are not yet wired into `PgStore` execution; DB user privileges / PostgreSQL RLS (Row-Level Security) are not yet enforced. |
| Plaintext secrets in config & unencrypted DB/RBAC files | **I** | `install_linux.sh` sets `chmod 600` on `server.conf` and `700` on `certs/`; `rbac.h` hashes user passwords with PBKDF2-HMAC-SHA256 | `db_pass`, `rest_api_token`, `rbac_jwt_secret`, and planned `soar_api_key` live as plaintext in `server.conf` with no env-var (`SEAHORSE_*`) or secrets-manager integration; `db_layer.h` does not enforce `sslmode=verify-full` for PostgreSQL connections. |
| Tampering or incomplete coverage of audit logs | **R** | `rbac.h` logs `login` attempts to `rbac/audit.log` | Only login events are audited in `rbac.h`; disposition changes, hunt queries, IR actions, user/tenant admin changes, and failed REST auth are not centrally recorded in an immutable/append-only audit stream. |

### TB5: ML Anomaly Engine (`ml_anomaly.h`) & Detection Pipeline

| Threat | Category | Existing Mitigations | Identified Gaps |
|---|---|---|---|
| Cross-tenant model poisoning / threshold masking | **T / D** | `MlAnomalyDetector` bounds `window_size` and runs seeded isolation forest + beaconing scorer; ReDoS caps exist in `regex_engine.h` | **Single global `MlAnomalyDetector` instance** shared across all devices and tenants (`server.cpp`). A noisy or compromised endpoint in Tenant A shifts the training window and anomaly scores for Tenant B; raw unnormalized features narrow outlier/normal separation. |
| Unhardened Sigma YAML parsing (when Phase 32 lands) | **D / T** | Phase 32 intentionally deferred wiring `sigma_engine.h` pending YAML parser hardening | Folded scalars, keyword-list selections, and regex limits in `sigma_engine.h` must be fuzzed and capped before enabling untrusted or tenant-uploaded rules. |

### TB7: Monitored Network → Network Sensor (`sensor/`)

The sensor reads packets that anybody can send, including people who know that it is there. It runs on its own machine or next to a gateway, only receives, and writes its events to a local file. Nothing ingests that file yet.

| Threat | Category | Existing Mitigations | Identified Gaps |
|---|---|---|---|
| A crafted packet takes over the sensor | **E** | Rust, no third-party code, checked access to every packet byte, `unsafe` only for the system calls in `linux.rs`. Transient user, no capability left once it listens, `NoNewPrivileges`, system call filter, no IP sockets, read-only file system except its log (`packaging/seahorse-sensor.service`) | The rule parser and the packet decoders run in the same process. No coverage-guided fuzzing, only random damage in `tests/damaged.rs`. |
| Traffic made to overload it (flood, costly rules, many alerts) | **D** | Fixed limits for connections, stream memory, work for each check, alerts and flow records per second, and log size. A failure costs the state of the current connections, not the process. Losses are counted in `stats` | One thread. Above its speed the kernel drops packets, and an attack in them goes unseen. A flood of half-open connections mostly pushes out its own; one of complete connections also pushes out others. |
| Hiding from the rules (evasion) | **T** | TCP is followed by what the receiver confirms, not by what a sender claims. Segments with a wrong checksum, an old time stamp, fewer hops left than others or numbers that do not fit are set aside until then (`tcp.rs`, `stream.rs`). Two versions of the same bytes and TCP in IP fragments give an `anomaly` event. HTTP paths are decoded and unusual requests read as Suricata does. `tests/evasion.rs` tries more than 40 tricks, and the alerts are compared with Suricata 7.0.10 | No IP defragmentation, no tunnels, no decryption. Which of two equally likely versions the receiver took stays unknown, so the `anomaly` event is the only sign. With one direction of a connection alone, nothing can be confirmed. A client that does not wait for answers can get past rules with `offset` or `depth`. |
| Private data in the events | **I** | No payload, no path of a request. The log is readable for its own user and group only | Names of servers and DNS queries are in the events, and say a lot about a person. |
| Somebody changes or deletes the events | **T / R** | Only the service's user and root can write them | They stay on the sensor, without a signature, until the agent ships them. |

### TB6: Supply Chain & Planned Update Channel (`agent_updater.h`, CI/CD)

| Threat | Category | Existing Mitigations | Identified Gaps |
|---|---|---|---|
| Compromised release artifact or malicious update push | **T / E** | `agent_updater.h` (planned) designs RSA-PSS over SHA-256 manifest verification; `updates_enabled = false` by default | **No signed releases, checksums attestation, or SBOM** in CI yet; no branch protection on `main` or secret scanning/push protection enabled on GitHub yet; CI runs on Ubuntu/Windows without ASan/UBSan or continuous fuzzing. |

---

## 5. Prioritized Remediation Roadmap

| Priority | Gap | Target Milestone | Issue Focus |
|---|---|---|---|
| **P0 (Critical)** | Enforce per-route RBAC + `tenant_id` isolation across all REST, Hunt, DB (`PgStore`), and in-memory engines; add tenant-isolation regression suite | `v5.2` | Full RBAC coverage + tenant isolation tests |
| **P0 (Critical)** | Set `rbac_enabled = true` by default (secure-by-default) and remove empty-token loopback auth bypass (or isolate strictly to explicit `--dev-no-auth` flag) + constant-time `rest_api_token` check | `v5.1.1` / `v5.2` | Fail-closed auth & RBAC default-on |
| **P0 (Critical)** | Device id is bound to the client certificate (`mtls_device_bind`, default `enforce`). The agent checks the server certificate against the configured IPv4 `server_ip` (`SSL_VERIFY_PEER` and `SSL_set1_host`, both unconditional). Still open: put `tenant_id` in the cert (or an enrollment record) | `v5.2` | Cert-to-tenant binding |
| **P0 (Critical)** | Rotate any historical `changeme-*` defaults in operator configs; remove secrets from plaintext `server.conf` via env-var / secrets manager support and enforce Postgres TLS. The product is still in development. | `v5.1.1` / `v5.2` | Credential rotation & secrets management |
| **P1 (High)** | Failed logins on `/api/auth/login` are throttled before PBKDF2 (see TB2). Still open: the same limit on other REST routes. `/api/auth/login`, `/api/auth/me`, `/api/ir/actions`, and `/api/ir/blocklist` call `json_escape`. A full pass over every other JSON builder is still open. | `v5.2` | REST rate limits beyond login |
| **P1 (High)** | Partition `MlAnomalyDetector` per tenant (and normalize features) so tenants cannot poison each other's baselines | `v5.2` | Per-tenant ML isolation & calibration |
| **P1 (High)** | Expand structured audit logging to all state-changing & query operations (`hunt`, `disposition`, `IR`, `RBAC admin`, failed auth) | `v5.2` | Comprehensive security audit log |
| **P2 (Medium)** | Add LibFuzzer / OSS-Fuzz targets (wire deserializers, HTTP parser, Hunt DSL, Sigma YAML) + ASan/UBSan to CI | `v5.2` | Continuous fuzzing & sanitizers in CI |
| **P2 (Medium)** | Add signed releases, provenance (`SLSA`), and CycloneDX/SPDX SBOM generation before enabling `agent_updater.h` | `v5.2` | Signed releases & SBOM |
