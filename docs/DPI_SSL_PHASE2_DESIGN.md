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
- Non-opt-in clients are spliced by the first rule, `ssl_bump splice !opt_in`, so they are never decrypted. The earlier bump happened because http_access denied the client and Squid force-bumped to show an error page; CONNECT is now allowed and the splice rule decides.
- Loopback test, client 127.0.0.1 not on the opt-in list: example.com was issued by Cloudflare TLS Issuing ECC CA 3 and www.google.com by Google Trust Services WR2, the real site CAs, not the SCS CA.
- Loopback test copy, with 127.0.0.1 temporarily listed only in that copy: example.com was bumped; PayPal, nhs.uk, gov.uk and apple.com were spliced.
- Decrypted requests are logged locally as method, URL, status and content type, with query strings stripped. File hashes are not produced yet. Proxy logs are not forwarded to SCS SIEM.
- No device enrolled. No traffic redirected. Fort, VPN services and firewall unchanged.
- The CA private key is only the mode 600 file under /workspace/han189/secrets.

## Before any enrolment

1. Add file-hash calculation that discards bodies, and forward the metadata to SCS SIEM.
2. DPO review of docs/DPIA_DPI_SSL_PHASE2.md.
3. Finnian confirms the device list.
4. Choose the separate VM.
