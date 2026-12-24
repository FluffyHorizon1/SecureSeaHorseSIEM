# SOC 2 Type I readiness map

This is a map from control areas to evidence that already exists in this
repository, and to gaps that do not. SecureSeaHorse SIEM is still in
development. It is the control pack described in `docs/roadmap-v6.md`. It
is not a SOC 2 report, not an attestation, and not a request to hire an
auditor. Type I would describe the design of controls at a point in time.
Nothing here says those controls have operated over a period.

Written against `main` at v5.1.2 plus the unreleased commits on that branch.
`docs/PILOT_READINESS.md` is a 26 November 2026 snapshot. Where it disagrees
with this file, this file follows the code and the workflows.

## How a change becomes a release

| Control design | Evidence | Gap |
|---|---|---|
| Code changes are proposed as pull requests and built by CI | `.github/workflows/ci.yml`. The `ci-pass` job fails unless every other job in that workflow succeeded. | Required reviewers and branch protection are repository settings. They are not set by a pull request. A green `ci-pass` is not, by itself, an approval. |
| A release is a `v*.*.*` tag, and only that tag publishes | `.github/workflows/release.yml` and `docs/RELEASING.md`. Branch pushes and pull requests do not run the release workflow. `publish` runs only for a tag push, in the GitHub Environment named `release`. | The `release` environment, and any required reviewers on it, have to be created in repository settings before the first tag. The workflow does not create them. No tag has been pushed since this workflow landed. v5.1.1 predates it. |
| The public tree does not hold private keys | `secret-scan.yml` (gitleaks). Tests generate certificates when they run. | A baseline file records historical placeholder lines. A new occurrence still fails the scan. |

## Build and dependency integrity

| Control design | Evidence | Gap |
|---|---|---|
| Third-party Actions are pinned to a commit | `ci.yml`, `release.yml`, `codeql.yml`, `secret-scan.yml` | A pin is not a lock of every package the runner image already contains. |
| OpenSSL 3.0+ and libpq 14+ are the minimum | `cmake/siem_dependency_versions.cmake`, the `dependency-versions` job, and the weekly run in `dependency-versions.yml` | The floor rejects older libraries. It does not pin one patch release. |
| Sanitizers and a bounded fuzzer run in CI | `Linux (ASan + UBSan)` and `Linux libFuzzer (ASan+UBSan)` in `ci.yml` | The fuzzer is a 60 second pass over ingest parsers, not a continuous fuzzing service. |
| A tagged build produces an SBOM, checksums, keyless signatures, and SLSA provenance | `release.yml` jobs `sbom` and `sign`. Cosign uses the job's GitHub OIDC token. `actions/attest-build-provenance` records provenance. Nothing stores a signing key in the repo. | Those artifacts exist only after the workflow runs. It has not run for a release after v5.1.1. A GitHub-hosted runner is not an isolated builder. This is not an SLSA level 3 claim. |
| Static analysis | CodeQL workflow for C/C++ and for Actions | CodeQL is not a penetration test. |

## Product controls an operator can point at

These describe the shipped defaults on `main`. Optional features stay off until an operator sets them.

| Control design | Evidence | Gap |
|---|---|---|
| Agents must present a client certificate | `create_server_context` sets `SSL_VERIFY_PEER \| SSL_VERIFY_FAIL_IF_NO_PEER_CERT`. TLS 1.2 is the minimum. A missing CA file stops the server. | Shipped `crl_path` is empty, so CRL checking stays off until an operator sets it. When `crl_path` is set and the file cannot be opened or parsed, the server exits. A loaded CRL is checked during the handshake and re-read when the file changes. The agent's check of the server certificate is the next row. |
| The agent checks the server certificate against `server_ip` | `create_client_context` in `client/src/client.cpp` sets `SSL_VERIFY_PEER` with no config switch. Every connection calls `SSL_set1_host` with `server_ip` before `SSL_connect`. `server_ip` has to pass `inet_pton` as an IPv4 address, or the client leaves the connection loop. When `crl_path` is set and the CRL cannot be loaded, the agent exits. | The name checked is that IPv4 address. `installer/install_linux.sh` puts the host name, `localhost`, `seahorse-server`, and `127.0.0.1` on the server certificate, plus any `SEAHORSE_SERVER_SANS`. Another address is absent until an operator sets that variable and runs `certs reissue-server`. `publish_copies` replaces the published certificate files by rename. `cert_pin_sha256` is empty unless an operator sets it. `ocsp_must_staple` defaults to false (`ocsp_stapling` itself defaults to on, and a missing staple is allowed). A failed CA load on the agent is a warning; the handshake then fails when the peer certificate cannot be verified. |
| The device id comes from that certificate | `mtls_device_bind` defaults to `enforce`, including when the key is absent. DNS SAN `device-<id>.agent.seahorse`, URI SAN `urn:seahorse:device:<id>`, or CN `device-<id>`. A mismatch is dropped. | The certificate does not carry a tenant id. REST, Hunt, and the database are not filtered by tenant. |
| The REST API does not start without a credential | Empty token and the old shipped default token are refused. Loopback with `rest_allow_noauth` is an explicit opt-in. Login failures are throttled. | RBAC is off unless `rbac_enabled` is set. OIDC keys are not read. |
| Chimera ingest is off, and the TLS syslog listener is off | `chimera_ingest_enabled = false` leaves message `0x0D` unparsed. `syslog_listener_enabled` defaults to false. When an operator turns the listener on, `create_syslog_tls_context` sets `SSL_VERIFY_PEER \| SSL_VERIFY_FAIL_IF_NO_PEER_CERT`, the bind is `127.0.0.1` unless `syslog_allow_remote` is true, and `/api/stats` reports the syslog counters. UDP 514 is not opened. | An operator can enable either feature. The CEF/LEEF forwarder `send()` is still a no-op. `syslog_device_id` (9000) is used only when the collector certificate has no device id. |
| Secret values are kept out of git | `secret-scan.yml` runs gitleaks. `.gitleaks.toml` flags a non-empty `rest_api_token`, `rbac_jwt_secret`, `rbac_secret`, `db_pass`, or `soar_api_key` in a `*.conf` file, and the old `changeme-*` defaults. | This scan covers the git tree and history. It does not read a running process log. The baseline file is described in the change-control table. |
| No runtime log redaction of config secrets | The server and the client have no redaction filter. Startup lines record the config path, the PostgreSQL host, port, and database name, and whether REST auth is a token or RBAC. Those lines leave out `db_pass`, `rest_api_token`, and `rbac_jwt_secret`. `rbac/audit.log` stores a fixed detail (`bad password` or `token issued`) and leaves out the password. | Leaving a value out of today's messages is not a control. `--create-admin` writes a generated password once to standard output. `db_link.h` hands `db_pass` to libpq as a value of its own and logs `PQerrorMessage` as libpq returns it, on one line. Application logs are files on the host. This repository does not ship a log pipeline. |

## Gaps with no control in this repository

- No backup scheduler and no retention job. `docs/PILOT_READINESS.md` already says the product does not ship either.
- No company incident-response runbook. The product has an incident-response engine for detections. That is not the operator's own incident process.
- No subprocessor register. The build uses GitHub Actions, Ubuntu runner images, vcpkg on Windows, OpenSSL, PostgreSQL client libraries, and the pinned Actions named in the workflows. A legal vendor list is not in this tree.
- No evidence that the `release` environment has required reviewers. That is a repository setting.
- No evidence here of who can push a tag. Tagging is a release.

An auditor engagement, a penetration test, and any change to repository settings are decisions for Mort. This map does not make them.
