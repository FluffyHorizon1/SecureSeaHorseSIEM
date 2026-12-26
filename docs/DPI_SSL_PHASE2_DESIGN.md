# DPI-SSL phase 2 design and staged deployment

This is a design plus a staged proxy. It is not in service.

## Design

- Explicit forward proxy, Squid with ssl-bump, on a separate small VM. Not on the Swiss fort, because that host carries Swiss Secure Core VPN customer traffic.
- SCS-owned devices only, opt-in: the device installs the SCS internal root CA and sets the proxy explicitly, or a policy applies only to addresses on the opt-in list.
- Clients not on the opt-in list must be spliced and refused, never decrypted.
- Bypass (splice) lists: banking, health, government, certificate-pinned apps. Starter lists are in the staged config and need review.
- Output to SCS SIEM: host, path without query string, method, status, content type, file hashes. No bodies. Cache disabled.
- CA key generated offline, mode 600, only under /workspace/han189/secrets.

## Staged state

- Config and lists: /workspace/han189/proxy on the admin box.
- Listener: 127.0.0.1:3129 only.
- Opt-in list: no device.
- Proxy process: stopped, because a loopback test showed a non-opt-in client was still bumped.
- No device enrolled. No traffic redirected. Fort, VPN services and firewall unchanged.

## Before any enrolment

1. Fix and test the rule that prevents decryption for clients not on the opt-in list.
2. DPO review of docs/DPIA_DPI_SSL_PHASE2.md.
3. Finnian confirms the device list.
4. Choose the separate VM.
