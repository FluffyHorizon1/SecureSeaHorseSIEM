# DPIA note: DPI-SSL phase 2 (decrypting forward proxy), draft for the DPO

Status: draft for Daniel Jessop, Data Protection Officer. Not sent. No device is enrolled and no traffic is decrypted.

## What is proposed

Phase 1, already live, records TLS handshake metadata only (server name, JA3/JA4 fingerprints, and certificates where TLS 1.2 sends them in the clear). It decrypts nothing.

Phase 2 would add an explicit decrypting forward proxy (Squid ssl-bump) for SCS-owned devices only, and only where the device opts in by installing the SCS internal root CA and pointing its proxy setting at the proxy, or by a policy that applies only to listed device addresses.

The proxy would send SCS SIEM only HTTP metadata: host, path, method, status, content type and file hashes. Bodies would not be stored. Query strings can contain personal data, so they should be stripped or hashed before storage.

## Hard limits

- Swiss Secure Core VPN customer traffic is never decrypted.
- Personal devices are never decrypted.
- Only SCS-owned devices that have opted in are in scope.
- Banking, health, government and certificate-pinned apps are on bypass lists and are spliced, not decrypted.
- The proxy is explicit. It is not inline, not transparent and not IPS.
- No device is enrolled and no traffic is redirected until the device list is confirmed with Finnian Bond.

## Why a separate VM

The Swiss fort (132.243.175.232) carries the VPN services wg0, wg-uk and wg-z and the haproxy front ends. A decrypting proxy on that host would sit next to customer VPN traffic, and a routing or firewall mistake could pull customer traffic into it. UK interception law makes that a hard rule. The recommendation is a separate small VM that has no route from the VPN interfaces, reachable only from approved SCS device addresses.

## Personal data

Decrypted HTTP can include names, account identifiers, message content indicators and browsing history of staff using SCS devices. That is personal data, and some of it may be special category if health or similar sites were not bypassed. Bypass lists reduce but do not remove this.

## Lawful basis and transparency

To be decided by the DPO. Likely legitimate interests for securing SCS systems, with a legitimate interests assessment. Staff whose SCS devices are enrolled should be told before enrolment: what is inspected, what is stored, how long, and who can see it.

## Retention and access

Proposed: HTTP metadata kept no longer than other SIEM events, access limited to SIEM administrators. To be confirmed by the DPO.

## Key handling

The internal root CA key was generated offline on the admin box and is stored only in a mode 600 file under /workspace/han189/secrets. It is not in the repository. Compromise of that key would allow impersonation of sites to enrolled devices, so it must stay offline and access-controlled.

## Current state

A staged Squid configuration exists on the admin box, bound to 127.0.0.1 only, with an opt-in list that contains no device. An earlier loopback test showed that denying a non-opt-in client with http_access made Squid force-bump the session to deliver an error page, so that client was shown a certificate issued by the SCS internal CA. The rule was changed to allow the CONNECT tunnel and then terminate clients that are not on the opt-in list. A later loopback test confirmed that a non-opt-in client received no certificate. In a separate test copy, loopback was temporarily listed as opted in: example.com was bumped to the SCS internal CA, while PayPal, nhs.uk, gov.uk and apple.com were spliced and kept their public certificates. The proxy was then stopped. No device is enrolled. Decrypted HTTP metadata is logged locally with the query string stripped, but file hashes are not produced yet and nothing is forwarded to SCS SIEM. It must not be started for any device until the device list is confirmed.
