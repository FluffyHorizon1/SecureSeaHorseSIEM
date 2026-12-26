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

## VPN peer inventory (read-only, 26 Dec 2026 about 09:51 UK)

Read from the live WireGuard state and the config comments on the Swiss fort. Nothing was changed. Key fingerprints are the first 8 characters of the peer public key.

| Interface | Key (first 8) | Allowed IPs | Name / comment | Last handshake (UK) | Notes |
|---|---|---|---|---|---|
| wg0 | Pb65UKO0 | 10.66.66.2/32 | purple-penguin | 26 Dec 09:51 | Laptop, renamed BB8 on 24 Dec |
| wg0 | 1MPCWXA+ | 10.66.66.3/32 | c3p0 | 26 Dec 09:50 | |
| wg0 | lj0TA39S | 10.66.66.4/32 | z-flip | 26 Dec 09:50 | Also the wg-z endpoint of 10.77.0.2 |
| wg0 | /gJn9eUM | 10.66.66.5/32 | orcne | 12 Dec 08:24 | Idle for two weeks |
| wg0 | AGP7uO9g | 10.66.66.6/32 | pixel | 26 Dec 09:48 | Also the wg-z endpoint of 10.77.0.3 |
| wg-uk | FNrwA0np | 0.0.0.0/0 | none | 26 Dec 09:49 | Upstream UK exit hop (178.62.46.7), not an end-user device |
| wg-z | JvfkRFZW | 10.77.0.2/32 | none (anonymous provisioning) | 25 Dec 19:55 | Endpoint 10.66.66.4 (z-flip via wg0) |
| wg-z | QB+GuKc6 | 10.77.0.3/32 | none (anonymous provisioning) | 25 Dec 20:31 | Endpoint 10.66.66.6 (pixel via wg0) |
| wg-z | 7D4pEILj | 10.77.0.4/32 | none (anonymous provisioning) | 24 Dec 23:24 | Public endpoint 108.177.29.22 |
| wg-z | kyuRSR7w | 10.77.0.5/32 | none (anonymous provisioning) | 25 Dec 03:53 | Public endpoint 172.217.120.161 |
| wg-z | WSdoaRLY | 10.77.0.6/32 | none (anonymous provisioning) | 25 Dec 08:30 | Public endpoint 108.177.6.1 |
| wg-z | YgUm18J/ | 10.77.0.7/32 | none (anonymous provisioning) | 25 Dec 15:09 | Public endpoint 175.158.232.125 |

Counts: wg0 5 peers, wg-uk 1 peer, wg-z 6 peers, 12 in total. The z-provisioning database (/var/lib/zexit/peers.db) holds the same 6 wg-z peers, with creation time and last seen, and no names. HAProxy keeps no client records: haproxy-zexit and haproxy-zprov have logging turned off.

No comment names a customer. Two points for Finnian to confirm:

- The wg-z provisioning service is described as "anonymous device provisioning", and its peers carry no names. Four of the six wg-z peers last connected from public addresses outside wg0, three of them in Google address ranges (108.177.x, 172.217.x). They cannot be matched to a named SCS device from the fort alone.
- wg-z carries Z Messenger relay traffic to www.zmessengers.com through an SNI forwarder that does not decrypt. If Z Messenger is used by people outside SCS, those wg-z devices would not be SCS staff devices even if SCS owns them.

## Sign-up plan (phase 2)

Nothing in this plan has been carried out. No device is enrolled and no traffic is redirected. Go-live needs DPO sign-off and Finnian's OK.

### 1. Proxy VM

- Recommendation: a **separate small cloud VM** (for example 2 vCPU, 2 GB RAM, 20 GB disk) from a provider other than the Swiss fort, with no route from wg0, wg-uk or wg-z.
- A VM on the Hetzner Proxmox host was considered. It runs only the GHES VM, and disk is plentiful (about 5.1 TB free). Memory is the limit: the host has 62 GiB, GHES is allocated 56 GiB, and only about 4.5 GiB was available at about 09:51 UK. GHES is the current top priority and its first setup is still running. A 2 GB proxy VM would leave little headroom, so Hetzner is only suitable if GHES memory is reduced or more RAM is confirmed free. The Hetzner host also has a public address and bridges (vmbr0, vmbr1), so the proxy port would need a firewall that allows only enrolled device addresses.
- The proxy listens only on its VPN-facing or private address, never on a public address without a source allow-list. Until go-live the staged proxy stays on 127.0.0.1:3129 on the admin box.

### 2. Steering VPN traffic without changing VPN configs before go-live

- Preferred: **client-side explicit proxy**. Each enrolled device gets the proxy address in its OS or browser proxy settings, or a PAC file. WireGuard configs, wg0, wg-z, wg-uk, haproxy-zprov and routing on the fort stay unchanged, because the device itself sends its web traffic to the proxy.
- Before go-live, the proxy VM can be built and tested with one test device that is not on a VPN, using the same explicit proxy setting. Nothing on the fort changes.
- Not proposed: transparent interception on the fort (policy routing or firewall redirects of VPN traffic). It would mean changing the fort's routing or firewall next to the VPN services, which is the risk the separate VM is meant to avoid.
- Devices that reach the proxy from outside the VPN are allowed only if their address is on the opt-in list. Everyone else is spliced, never decrypted.
- wg-z is a special case: it only carries Z Messenger relay traffic to www.zmessengers.com, and that relay is likely certificate-pinned. It should stay out of decryption unless Finnian decides otherwise.

### 3. Installing the SCS CA on each device type

Only the CA certificate is distributed, never the key.

- **Windows** (c3p0): import into Local Machine\Trusted Root Certification Authorities with `certutil -addstore Root`, or by Group Policy / Intune.
- **Linux**: copy to /usr/local/share/ca-certificates/ and run `update-ca-certificates`. Firefox and Chrome on Linux may use their own stores (NSS), so add it there too with `certutil -d sql:$HOME/.pki/nssdb`.
- **macOS**: add to the System keychain and set to Always Trust, by profile or `security add-trusted-cert`.
- **Android** (pixel, possibly z-flip): install as a user CA under Settings > Security > Encryption & credentials. Since Android 7, apps do not trust user CAs unless the app opts in, so many apps will fail rather than be inspected. A device-owner managed install is needed for system-wide trust.
- **iOS / iPadOS**: install a configuration profile, then turn on full trust under Settings > General > About > Certificate Trust Settings.
- **Firefox** on any platform: Settings > Privacy & Security > Certificates, or the enterprise policy `Certificates.Install`.
- Record each install: device, date, who installed it, and the CA fingerprint (SHA-256 1A:2B:5E:15:69:BC:C6:27:98:3C:60:2B:89:24:B4:4E:9E:C0:77:0F:3D:11:DF:30:C7:C9:26:24:88:60:45:CD).

### 4. Enrolment order

1. DPO sign-off, and the user notice sent to the people using the devices.
2. Finnian confirms the device list against the inventory above, including who uses the unnamed wg-z peers.
3. Build the proxy VM, copy the staged config, and bind it to the VM's private address with the source allow-list.
4. Enrol one device, check that bypass sites keep their public certificates and that only metadata reaches SCS SIEM.
5. Enrol the remaining confirmed devices one at a time.

### 5. Rollback

- Remove the proxy setting or PAC file from each device. Traffic then goes out directly again, with no VPN change needed.
- Remove the SCS CA from each device's trust store.
- Remove the device addresses from the proxy opt-in list, so any remaining client is spliced.
- Stop the proxy on the VM. Keep the VM and its logs for the DPO's retention period, then retire it.
- If the CA key is suspected to be exposed, treat the CA as revoked and remove it from every device.
- The VPN interfaces and configs are never changed by enrolment, so rollback does not touch them.
