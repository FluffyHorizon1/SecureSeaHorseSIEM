# TLS metadata inspection (passive, no decryption)

SCS SIEM can record the parts of a TLS handshake that travel in the clear and
raise detections from them. Nothing is decrypted, no key is held, and no packet
is sent, dropped or changed.

## Parts

| Part | What it does |
|---|---|
| `scs-tls-meta` (`client/src/tls_meta_collector.cpp`) | Linux collector. Opens one `AF_PACKET` socket, only receives on it, and writes one JSON line per handshake. |
| Agent `tls_meta_enabled` | The Linux agent tails that file and forwards new lines in `MSG_LOG_BATCH` with source `tls-metadata`. Off by default. |
| Server `tls_meta_enabled` | Stores each handshake as security event `tls_metadata` and runs the detections below. On by default; with no collector nothing arrives. |

## Fields recorded

- `src_ip`, `src_port`, `dst_ip`, `dst_port`, time
- `sni`: the server name in the ClientHello, empty when there is none
- `ja3`, `ja4`: client fingerprints
- `ja3s`, `ja4s`: server fingerprints
- `tls_version`: the negotiated version
- certificate, **only when the server sends it in the clear (TLS 1.2 and older)**:
  `cert_subject`, `cert_issuer`, `cert_not_before`, `cert_not_after`,
  `cert_self_signed`, `cert_expired`, `cert_sha256`

TLS 1.3 encrypts the certificate, so for TLS 1.3 sessions `cert_seen` is false.
Seeing those certificates would need decryption, which this feature does not do.

No payload, URL or application data is recorded.

## Detections

| Rule | Severity | When |
|---|---|---|
| `tls_known_bad_ja3` | high | JA3 or JA4 is on `tls_bad_fingerprint_file` (ships the abuse.ch SSLBL JA3 list) |
| `tls_bad_cert_external` | medium | Self-signed or expired certificate from an external server address |
| `tls_no_sni_raw_ip` | low | TLS to an external address with no server name |
| `tls_rare_sni` | low | Server name not seen before, after `tls_rare_sni_warmup` handshakes |
| `tls_periodic_beacon` | medium | At least 7 handshakes from one client to one destination at regular intervals (coefficient of variation at most 0.15, 10 s to 1 h apart) |

Detections are written to `security_events` and `threat_detections`, with a
cooldown of 30 minutes per device, rule and indicator.

## Running the collector

```bash
scs-tls-meta --interface eth0 --ports 443,8443,65432 --out /var/log/scs-tls-meta/tls.jsonl
```

Give the service only `CAP_NET_RAW`. Then set in the agent config:

```
tls_meta_enabled = true
tls_meta_file    = /var/log/scs-tls-meta/tls.jsonl
```

The collector sees the traffic of the interface it listens on. It does not
listen on VPN tunnel interfaces unless it is told to.
