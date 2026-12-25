# SCS SIEM v6.0.0

Released 25 December 2026. This is the first SCS SIEM release since v5.1.1 (29 November 2026). It includes the v5.1.2 certificate work, which was never published, and everything merged since.

## Compatibility with v5.1.1 agents

The agent protocol has not changed: mutual TLS, protocol v2, HMAC-SHA256. A v5.1.1 agent keeps reporting to a v6.0.0 server. The new test `test_compat_v511` builds the v5.1.1 agent from its tag, connects it with device binding enforced, and checks that its telemetry is accepted. It runs in CI.

Agents already enrolled with a certificate named `device-<id>` are unaffected by device binding, which now defaults to `enforce`.

The version number is 6.0.0 at Finnian's request. The v6.0 items on the roadmap (eBPF collector, wire protocol v3, Windows ETW provider, macOS agent) are not part of this release, and nothing that v5.1.x agents rely on has been removed.

## Added

- Incident response guardrails (Phase 36): allowlist, protected devices, action caps, maximum block lifetime, dry run by default, and a kill switch that survives a restart.
- Signed blocklist and a dry-run agent enforcer (Phase 37), off by default.
- Block rules from threat feeds (Phase 38), off by default.
- Network sensor (Phase 39), a separate detect-only Rust program. Nothing ingests its events yet.
- TLS syslog listener on TCP 6514 with mutual TLS, off by default.
- Chimera deception-event ingest, off by default.
- The brute force, C2 and exfiltration playbooks now fire (#65). Five failed logins from one source within five minutes raise a brute force incident that names the attacker. Responses stay in dry run unless an operator turns dry run off and fills in the allowlist.
- The socket peer address is stored beside the address the agent reports.

## Fixed

- Two remote crashes in the ingest path (#71).
- Healthy agents are no longer flagged as C2 beacons (#67).
- Windows logon events keep their username and address (#66).
- Ingest HMAC fails closed, and protocol v1 is refused unless explicitly allowed (#32).
- REST JSON escaping and numeric column types (#31).

## Security

- The agent `device_id` is taken from the verified client certificate. `mtls_device_bind` defaults to `enforce`.
- v5.1.2 certificate issuance and CRL loading: an existing CA is kept, and new certificates carry the right extensions and subject alternative names.
- Login record and file path parsing no longer uses regular expressions on untrusted input (#71).

## Downloads

- `scs-siem-agent-6.0.0-linux-x86_64-static.tar.gz`: Linux x86-64 agent, statically linked.
- `scs-siem-agent-6.0.0-linux-arm64.tar.gz`: Linux arm64 agent, statically linked.
- `scs-siem-agent-6.0.0-windows-x64.zip`: Windows x64 agent with its OpenSSL DLLs.
- `seahorse-server-6.0.0-linux-x86_64.tar.gz` and `seahorse-agent-6.0.0-linux-x86_64.tar.gz`: dynamically linked Linux builds from the release workflow, with checksums, SBOM and signatures.
