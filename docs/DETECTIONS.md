# Detections inventory (v5.1.1, `main`)

**Audience:** Lead Researcher, before any design-partner outreach.

**Rule:** this list is taken from the code on `main` (v5.1.1) unless a
section says otherwise. File paths are the source of truth. Config flags that exist
but are not read, and headers that are not included by `server.cpp` /
`client.cpp`, are **not** live. Do not quote this as a complete Sigma, syslog,
or USB product.

Date of inventory: 27 Nov 2026 (Europe/London), updated after v5.1.1 was
merged to `main` (#25, `5458745`). Earlier drafts of this file described
`v5.1.0` / `v5.1.1-prep`, where the auth parsers were not called and the
agent scrape missed most Windows logons. That is no longer true; see §1 and
§2.3. Not tagged or released.

---

## 1. How telemetry reaches the detectors

| Source | What is collected | Path |
|---|---|---|
| Agent auth-log collection (Windows) | Security channel Event IDs 4624 / 4625 / 4634 / 4648 / 4672 / 4740 by EventID XPath (not Level), up to `auth_log_max_events_per_cycle` (default 32) and `auth_log_max_bytes_per_cycle` per cycle (the rest follows in later cycles), with an Evt bookmark that is saved once the server has confirmed the events; after a lost connection some can arrive twice. The first run only sets the bookmark; no history is back-filled. Sent as `MSG_LOG_BATCH` (0x0C), **HMAC/v2 only**. The last record is also rendered into the 512-byte `raw_log_chunk` preview. | `client/src/client.cpp` (`scrape_logs`, `send_log_batches`), `client/src/win_event_log.h`, `client/src/log_batch.h` |
| Agent auth-log collection (Linux) | `/var/log/auth.log` and/or `/var/log/secure` (each if present) plus the first existing of `/var/log/syslog`, `/var/log/messages`, with inode + offset tracking and rotation handling. Offsets are saved once the server has confirmed the lines; after a lost connection some can arrive twice. First run baselines to end-of-file. Every new line is sent, up to `auth_log_max_bytes_per_cycle` of text per file and cycle and in as many messages as needed; the rest follows in later cycles. Same `MSG_LOG_BATCH` path and 512-byte preview. | `client/src/client.cpp` (`scrape_logs`), `client/src/log_tail.h`, `client/src/log_collect.h` |
| Agent metrics | CPU, RAM, disk, net counters on the same telemetry report | `client/src/client.cpp` |
| Process / connection / session / software / FIM reports | Separate wire messages, deserialized on the server | `server/src/process_monitor.h`, `connection_inventory.h`, `session_tracker.h`, `software_inventory.h`, `fim_common.h`; dispatch in `server/src/server.cpp` |

Two server paths consume this telemetry:

- `process_report` (`server/src/server.cpp`) runs the log-oriented detectors
  (regex pack, traffic and network heuristics, IoC match, and Sigma when
  enabled) on `RawTelemetry.raw_log_chunk`, which is only the **512-byte
  preview** of the last collected record.
- `process_log_batch` handles `MSG_LOG_BATCH`: every record goes to the auth
  parsers (§2.3). Batch records are **not** passed through the regex pack or
  Sigma.

With `hmac_enabled = false` (or an HMAC/v2 handshake that fails) the agent
sends no batch. The server drops that CRC-only session unless
`allow_protocol_v1` is true, so the preview does not reach `process_report`
on a default install. With `auth_log_enabled = false` the agent also leaves
`raw_log_chunk` empty. There is no separate JSON log parser. The syslog
listener (TLS, TCP 6514) is off by default (§3.2). UDP 514 is not opened.

---

## 2. Live on `main`

### 2.1 Built-in regex rules

`server/src/regex_engine.h` (`RegexEngine::load_builtin_rules`, always on
when the server starts; `server/src/server.cpp` constructs `RegexEngine` with
`rules_file`, default `rules.conf`). Matching is per line of `raw_log_chunk`,
case-insensitive ECMAScript, lines truncated to 4 KiB, `matched_text` to 512
bytes.

User rules in `server/config/rules.conf` (pipe-delimited
`name|severity|category|pattern`) override a built-in of the same name.
The pattern is everything after the third `|`, so it can contain `|`
(alternation). A line that does not load (missing field, unknown severity,
oversized pattern, or a pattern that does not compile) is skipped with a
warning in the server log and is not counted as a user rule; a rule of the
same name stays active.
The shipped `rules.conf` is comments and examples only; no extra user rules
are active unless an operator adds them.

| Rule name | Severity | Category | Detects (pattern intent) | Data source |
|---|---|---|---|---|
| `ssh_failed_password` | high | auth_failure | `failed password for … from …` (IPv4 dotted-quad) | Linux auth / syslog chunk |
| `pam_auth_failure` | high | auth_failure | `pam_unix(…): authentication failure` | Linux auth / syslog chunk |
| `sshd_invalid_user` | high | auth_failure | `invalid user … from …` (IPv4) | Linux sshd / syslog chunk |
| `win_logon_failure_4625` | high | auth_failure | `<EventID>4625</EventID>` or `event id[: ] 4625` | Windows Event XML / text in the chunk |
| `win_logon_failure_generic` | medium | auth_failure | `audit failure` … `logon` | Windows Event text |
| `su_failed` | high | auth_failure | `su[…]: failed su for …` | Linux su / syslog chunk |
| `sudo_failed` | critical | privilege_escalation | `sudo:` … `NOT in sudoers` | Linux sudo / syslog chunk |
| `sudo_session_open` | low | privilege_escalation | `sudo:` … `session opened for user root` | Linux sudo / syslog chunk |
| `win_priv_escalation_4672` | medium | privilege_escalation | Event ID 4672 (same two shapes as 4625) | Windows Event XML / text |
| `service_start_failed` | medium | service_failure | systemd unit failed to start | Linux syslog chunk |
| `oom_killer` | critical | resource_exhaustion | kernel OOM killer | Linux syslog chunk |
| `segfault` | high | crash | `segfault at <hex>` | Linux syslog chunk |
| `sshd_max_auth_exceeded` | critical | brute_force | sshd max auth attempts exceeded | Linux sshd / syslog chunk |
| `sshd_connection_reset` | medium | brute_force | connection reset/closed by … `[preauth]` | Linux sshd / syslog chunk |
| `win_account_locked_4740` | high | account_lockout | Event ID 4740 | Windows Event XML / text |
| `win_password_changed_4723` | low | account_change | Event ID 4723 | Windows Event XML / text |
| `iptables_drop` | medium | firewall | `iptables` … `DROP` | Linux syslog chunk |
| `ufw_block` | medium | firewall | `[UFW BLOCK]` | Linux syslog chunk |

The `event id[: ] NNNN` alternatives carry a trailing `\b` (fixed in #20), so
`event id: 46250` no longer matches the 4625 rule. The `<EventID>4625</EventID>`
form is exact. Oversized `rules.conf` patterns are rejected, not truncated.

### 2.2 Threshold alerts

`server/src/alert_engine.h`, fed from regex `SecurityEvent`s in
`process_report`. These are counts-in-a-window, not extra detectors. Defaults
(`AlertConfig::load_defaults`): auth_failure 5/300s, brute_force 3/60s,
privilege_escalation 2/120s, account_lockout 1/60s, resource_exhaustion
1/60s, crash 2/300s. Written to `alert_log` (default `alerts.log`).

### 2.3 Auth line parsers (live via `MSG_LOG_BATCH`)

`server/src/session_tracker.h` (`SessionScanner::parse_auth_record`) and
`server/src/auth_log_ingest.h`. The server picks the parser from the record's
source tag (`windows-security` -> Windows XML parser; `linux-auth` /
`linux-syslog` -> Linux parser), so a Linux server can parse Windows Event XML.
`client/src/session_tracker.h` is an identical copy.

- Windows: real `<EventID>` tokens or `Event ID: NNNN` text for 4624, 4625,
  4634, 4648, 4672, 4740; user and source IP from `TargetUserName` /
  `IpAddress`.
- Linux: sshd `Failed password for … from …` (failure), sshd `Accepted
  <method> for … from …` (success), any `sudo:` line containing `COMMAND`
  (privilege escalation; the user is captured, not the `sudo` token), and
  `su` lines with `Successful` / `session opened` (privilege escalation).
  Failed `su` and sshd `Invalid user` lines are **not** parsed here; they are
  only caught by the regex pack on the preview (§2.1).
- Each failed logon is forwarded twice to `AlertEngine` as `auth_failure`
  (medium) and `brute_force` (high), so the 5/300s and 3/60s thresholds in
  §2.2 apply. Privilege escalation and account lockout events map to their
  categories.
- Every auth event is ingested by `CorrelationEngine` (source `session`);
  that includes the new `auth_brute_force` rule (3 failed logons in 60s,
  per device). `brute_force_then_login` needs a successful logon on the host
  the brute force was seen on, within 10 minutes. It does not compare the
  user or the source address, so on a host that is under attack all the time
  an ordinary logon raises it too.

Limits:
- Auth parsing runs only on `MSG_LOG_BATCH` records. If the batch is not
  sent (HMAC/v2 off, older agent or server), `process_report` still runs
  only the regex pack over the 512-byte preview.
- Parsers are plain string scans (no `std::regex`) over the first 64 KiB of
  each record. User names and addresses are cut at 256 bytes and sudo
  commands at 512 bytes; the event still fires.
- Windows collection starts at the first run; earlier events are not
  imported. A first-run baseline also applies to Linux files.
- Usernames and IPs are only as good as the log line. A host that writes the
  same sshd/sudo line to both `auth.log` and `syslog` is read from both files,
  so the same event can arrive twice.

### 2.4 Traffic classification

`server/src/traffic_classifier.h`, called from `process_report` when
`classifier_enabled` is true (default true in `server/config/server.conf`).
Uses per-device baselines plus the raw log and regex events:

- `detect_ddos` — inbound volume vs baseline / absolute cap
- `detect_portscan` — refused connections / log patterns
- `detect_bruteforce` — auth-failure counts from regex events + log
- `detect_exfiltration` — outbound volume vs baseline / absolute cap
- `detect_c2_beaconing` — log signatures only: Cobalt Strike / `beacon.dll`,
  Meterpreter / `reverse_tcp` / `reverse_https` / `reverse shell`, explicit
  beacon timing (`beacon sleep`, `heartbeat c2`, or an interval phrase next
  to a C2 token), and DNS tunneling tools (`iodine`, `dnscat`, `dns2tcp`,
  a DNS TXT query). Bare `type65` (HTTPS/SVCB, including substrings such as
  `prototype655`) and plain "check-in interval" / "callback interval" status
  lines do not match. An earlier check on the gap between agent reports was
  removed: that gap is the agent's fixed ~2 s sleep, and it flagged healthy
  hosts as high `c2_periodic_beacon`. One alert is kept per device and
  sub-type for `cls_c2_alert_cooldown_min` minutes (default 30, clamped to
  15–60). Further matches increment `repeat_count` and are not written again
  or sent to incident response.
- `detect_lateral_movement` — log-pattern heuristics

The volume and in/out ratio checks score byte deltas per report. A report
whose counters went backwards (reboot, interface reset), or that arrives
more than twice the device's usual report interval after the previous one
(reconnect, outage), is not scored; it only becomes the reference point
for the next report.

Threshold keys are `cls_*` in `server.conf`. Findings can carry a MITRE
technique from a lookup table in the same header.

### 2.5 Network deep inspection

`server/src/network_inspector.h`, used from `server/src/server.cpp` when
configured. Categories (from the header): `dns_tunnel`, `dga`,
`proto_anomaly`, `syn_flood`, `entropy`. DNS analysis looks at queries
extracted from the raw log (DGA-ish entropy/consonant ratio, deep
subdomains, a short list of suspicious TLDs). This inspects telemetry and
log text, not a packet capture TAP.

### 2.6 Threat intelligence

`server/src/threat_intel.h` (`ThreatIntelEngine::match`). Matches the agent
client IP and IPv4 addresses (against `ip` and `cidr` entries) / domains /
hashes / URLs / email addresses extracted from `raw_log_chunk` against
loaded feeds (`server/src/server.cpp` loads configured feeds). A domain
entry also matches its subdomains. The loader only reads
**`.csv` files** and the format is **pipe-delimited**
`type|value|severity|description|mitre_id|tags` (`server/src/threat_intel.h`).
It is not a JSON loader; `server/config/feeds/README.md` describes the
format. A line is a comment only if it starts with `#`. Lines the matcher
could never use are skipped with a warning in the server log instead of
being loaded: unknown types, `ip` / `cidr` values that are not IPv4 (IPv6
is not matched: agents report IPv4 addresses and log text is searched for
IPv4 only), and `useragent` entries. User agents are not matched: the text
checked against feeds is an auth-log or syslog line or a Windows logon
event, and no agent source collects the web or proxy logs where user
agents appear.
Three sample files ship in `server/feeds/` (37 indicators). The Linux
installer copies them to the directory `feeds_dir` leads to, and a build
copies them next to the shipped `server.conf`, so a default install matches
those samples. They show the format and are not a threat feed: an operator
has to add real ones. User Manual §3.2 says how to switch the samples off. Types: `IoCType` in the header. Machine name and OS
user are accepted by the API but reserved and unused.

### 2.7 File integrity monitoring

`server/src/fim_monitor.h` (`FimMonitor::process`): compares successive
agent FIM reports and emits add/modify/delete alerts, with path-based
severity and MITRE tags in the same file. First report is a baseline, not
an alert. Data source: agent FIM reports, not the log chunk. Dot directories
are included. A file above `fim_max_file_size` has no hash, so changes to it
are not detected.

### 2.8 Suspicious processes and connections

- **Processes:** `server/src/process_monitor.h` (`ProcessScanner`). If
  `detect_suspicious` is true, flags names containing a default list
  (`mimikatz`, `lazagne`, `procdump`, `psexec`, `nc.exe`, `ncat`,
  `netcat`, `nmap`, `powershell_ise`, `wscript`, `cscript`, `mshta`,
  `certutil`, `bitsadmin`, `regsvr32`, `rundll32`, `whoami`,
  `systeminfo`, `tasklist`, `net.exe`, `cryptominer`, `xmrig`,
  `minerd`, `cgminer`). `server/src/server.cpp` feeds those to the
  correlator and can open a high-severity incident. Data source: agent
  process reports. Name-contains heuristics will also match some
  legitimate admin tools (`whoami`, `tasklist`, `certutil`, …).
- **Connections:** `server/src/connection_inventory.h` flags remote ports
  in a default set (4444, 5555, 6666, 7777, 8888, 9999, 1337, 31337,
  6667, 6697, 4443, 8443). Data source: agent connection reports.
  `server/src/server.cpp` can ingest those as `suspicious_connection`.

### 2.9 Correlation

`server/src/correlation_engine.h` (`load_default_rules`), wired when
`correlation_enabled` is true. Built-in multi-stage rules (names from the
header):

| Rule | Intent (from `description` in code) | Window |
|---|---|---|
| `brute_force_then_login` | Brute force then a successful login | 600s |
| `ioc_then_exfil` | IoC match then exfil pattern | 900s |
| `fim_and_c2` | FIM change then C2 beaconing | 600s |
| `multi_device_campaign` | Multiple high-severity events across devices | 300s |
| `privesc_suspicious_proc` | Privilege escalation + suspicious process | 300s |
| `dns_tunnel_exfil` | DNS tunneling + exfil | 900s |

Stage sources and categories come from `server/src/event_names.h`, which
the detectors use too, and `tests/test_correlation_rules.cpp` checks every
stage against what the detectors emit. IoC matches, FIM alerts and network
inspector findings reach the correlator as `ioc`, `fim` and
`network_inspector` events. A FIM report reaches it as one event per kind of
change and severity (for example `fim_modified` / critical), not one per
file. The first stage of `brute_force_then_login` is
the traffic classifier's `bruteforce` detection, which needs 5 auth
failures in one report; the agent's single-line preview (§1) does not reach
that, so with the current agent the rule does not fire. There is no
scan-then-exploit rule: no detector emits an exploitation-attempt event.

### 2.10 ML anomaly

`server/src/ml_anomaly.h`, landed in v5.1.0, called from `process_report`.
Isolation forest on per-device telemetry features. `interval_ms` is the
agent's report gap and is only an isolation-forest feature. It is not passed
to `BeaconingScorer`, so a regular telemetry timer is never scored as C2
(`T1071`). `BeaconingScorer` remains for a future caller that has
per-connection or DNS intervals (`note_flow_interval`). Output is anomaly
scores / findings (exposed via `GET /api/anomalies` in v5.1.0), not the
regex alert log. Features are raw (not per-feature normalised); the v5.1.0
notes already call that a precision limitation. Baselines are not partitioned
per tenant.

---

## 3. In v5.1.1 but off by default or partial

Do not describe these as active detections for a customer unless an operator
has turned them on and checked them.

### 3.1 Sigma subset (`sigma_enabled = false` by default)

- Header-only Sigma YAML *subset* in `server/src/sigma_engine.h`, wired by
  `server/src/sigma_ingest.h` and `process_report`. `server.cpp` reads
  `sigma_enabled` (default false) and `sigma_rules_dir`.
- When enabled, hits go to `AlertEngine::raise_sigma` (rule id, title, level)
  and to `security_events` when Postgres is up.
- It evaluates `raw_log_chunk` only (the 512-byte preview). It never sees the
  full `MSG_LOG_BATCH` records.
- Keyword-style rules can match the raw log line. Field-map rules
  (`Image|endswith`, …) need structured fields that `process_report` does not
  populate today. The server logs a warning at start-up for each rule that
  uses such a field, also when only an exclusion (`and not filter`) does and
  the rule therefore over-fires, and reports how many rules can match.
- Unsupported: most community-rule features (`|cidr`, aggregations,
  auto-reload, logsource filtering, …). `sigma_auto_reload` and
  `sigma_reload_s` are not read; rules load once at startup.
- Wildcards (an unescaped `*` or `?` in a value) and inline lists
  (`['a', 'b']`) are not supported. A rule that uses one is skipped at load
  with a warning that names the rule; it used to load and never match.
  `\*` and `\?` are the plain characters, as in Sigma.
  `server/config/sigma/README.md` describes the subset.
- Sample rules under `rules/sigma/`; the existing `server/config/sigma/*.yml`
  load as keyword lists.

### 3.2 Syslog

`SyslogIngestor::parse` and `SyslogForwarder::to_cef` / `to_leef` are
implemented and unit-tested. The TLS listener on TCP 6514 is wired and
shipped off (`syslog_listener_enabled = false`). It requires mTLS, binds
loopback unless `syslog_allow_remote` is true, and feeds parsed messages
through the same regex rules as an agent `raw_log`. A rule hit is stored in
`security_events`, goes to the correlator, counts towards the alert
thresholds (`alerts.log`), and is written to the server log when it is high
or critical (`server/src/syslog_hits.h`). The other detectors (IoC matching,
network inspection, traffic classification, Sigma) do not see syslog.

A syslog hit does not raise an incident by itself. The only device id and
address in it are the collector's, so the `critical_response` playbook would
record a block and a quarantine of the collector, not of the host in the
message. A correlation rule that syslog hits contribute to can still raise
one. Alert thresholds are counted per collector device id, so all
appliances behind one collector share a count.

UDP 514 is not opened. The CEF/LEEF forwarder `send()` is still a no-op.

The 26 Nov security and CI changes (REST fail-closed, login throttle,
gitleaks, threat model) do not add detectors.

---

## 4. Known gaps (not live, even if a flag or header exists)

| Item | Evidence | Status |
|---|---|---|
| Sigma on by default | `sigma_enabled = false` in `server/config/server.conf`; subset engine only, see §3.1 | Off until an operator enables it; preview-only input |
| Syslog UDP 514 and the CEF/LEEF forwarder | UDP is not opened; `SyslogForwarder::send` is a no-op (§3.2) | Not implemented |
| Syslog TLS TCP 6514 | Wired, shipped off. mTLS, loopback unless `syslog_allow_remote` (§3.2) | Off until `syslog_listener_enabled = true` |
| JSON log parser | No ingest class; JSON appears in REST (`json_escape`) and Hunt, not as a partner log format | Not a detection source |
| USB / peripheral monitor | Phase 19 **PLANNED -- NOT WIRED**; `usb_monitor.h` is not included from `server.cpp`; `usb_enabled = false` | Not live |
| Reporting / compliance packs | Same file, Phase 18 **PLANNED -- NOT WIRED**; `reports_enabled = false` | Not live |
| Agent auto-update | Phase 17 **PLANNED -- NOT WIRED**; `updates_enabled` | Not live |
| OIDC | `rbac_oidc_*` keys documented as planned, not read | Not live |
| Auth-log batch without HMAC/v2 | `MSG_LOG_BATCH` is sent only when `hmac_active` | With HMAC off only the 512-byte preview reaches the server |
| Historical logons | Windows bookmark and Linux offsets baseline on first run | No back-fill of events from before the agent started |
| Windows channels other than Security | `win_event_log.h` polls Security Event IDs 4624/4625/4634/4648/4672/4740 only | Not a full channel forwarder |
| Curated IoC feeds / JSON feeds | `server/feeds/` holds three small sample files; the loader is pipe-CSV only | Engine is live, but a default install has only the samples (37 indicators) |
| Cert-to-device binding | Enforced by default (`mtls_device_bind=enforce`): the device id comes from the peer certificate (DNS SAN, URI SAN, or CN), and a payload that claims a different id is dropped. `warn`/`off` exist for migration. The cert still does not carry a tenant id. | See `docs/THREAT_MODEL.md` |
| Per-tenant ML, complete per-route RBAC | `docs/THREAT_MODEL.md` | Isolation gaps, not missing rules |
| Community Sigma coverage, `|cidr`, correlation-style Sigma, auto-reload | §3.1 | Not supported |

---

## 5. How to talk about this before outreach

Safe: “v5.1.1 has a built-in regex pack over a 512-byte agent log preview,
and, when the agent and server run protocol v2 with HMAC (the default),
the agent ships Windows Security logon events (4624 / 4625 / 4634 / 4648 /
4672 / 4740) and Linux `auth.log` / `secure` / syslog records that the server
parses into failed-logon, privilege-escalation and lockout alerts and an
`auth_brute_force` correlation. It also has threshold alerts, traffic and DNS
heuristics, IoC matching once an operator adds pipe-delimited CSV feeds (none
ship), FIM diffs, process/connection name-and-port heuristics, a small
correlation pack, and unsupervised ML anomaly scores. Agent-to-server mTLS is
required on port 65432.”

Not safe: “We ingest syslog as a SIEM collector” (the listener on TCP 6514
is TLS only and off by default, UDP 514 is not opened, and syslog hits do not
start incident response), “we collect every Windows event channel,” “we import historical
logs” (collection starts when the agent starts), “Sigma is on” (off by
default, preview-only, small subset), “we ship community Sigma coverage,”
“USB device control is on,” “JSON IoC feeds come pre-loaded,” “PDF reporting
is on,” “the client certificate carries a tenant id” (it carries a device
id; `mtls_device_bind` defaults to `enforce`), or any claim that macOS
agents are supported.
