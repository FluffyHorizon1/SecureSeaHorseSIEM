# DPIA note: TLS inspection (passive metadata and DPI-SSL phase 2), for the DPO

To: Daniel Jessop, Data Protection Officer (privacy@sc-solutions.co.uk)
From: SCS SIEM engineering
Status: draft for DPO review. Not sent. DPO sign-off pending. No device is enrolled for decryption and no traffic is decrypted.

This note asks the DPO to review two related pieces of processing:

1. **Phase 1, passive TLS metadata (built and deployed).** A receive-only collector copies TLS handshakes and records metadata. It decrypts nothing and holds no keys.
2. **Phase 2, decrypting forward proxy (staged only).** An explicit Squid ssl-bump proxy that would decrypt HTTPS for opted-in SCS-owned devices. It is not in service.

## 1. Scope

- Phase 1 runs on SCS-owned servers only: the Swiss fort (132.243.175.232, collector on eth0) and the Hetzner GHES host (176.9.102.185, collector on vmbr0). It sees the handshakes of connections to and from those hosts.
- Phase 2 scope is **only SCS-owned devices that opt in**. A device opts in by being listed by address in the proxy's opt-in list and by having the SCS internal root CA installed and its proxy set explicitly.
- Any client not on the opt-in list is **spliced**: the encrypted session is passed through untouched and the client sees the real site's certificate. This was tested on loopback (see section 8).
- Out of scope, and never decrypted: Swiss Secure Core VPN customer traffic, and personal devices.
- The phase 2 proxy is explicit. It is not inline, not transparent and not an IPS. It is staged on loopback (127.0.0.1:3129) only.
- No device is enrolled until Finnian Bond confirms the list of SCS-owned devices.
- **Ownership statement.** On 26 Dec 2026 at 09:50 UK, Finnian Bond stated that all devices connecting to the VPNs are owned by SCS, so every VPN device is in scope for phase 2. A read-only inventory of the Swiss fort at about 09:51 UK found 12 peers: wg0 5 (purple-penguin/BB8, c3p0, z-flip, orcne, pixel), wg-uk 1 (the upstream UK exit hop, not an end-user device) and wg-z 6. The wg-z peers come from anonymous provisioning and have no names, and four of them last connected from public addresses outside wg0. No comment names a customer. Finnian should confirm who uses the unnamed wg-z peers before they are enrolled.

## 2. Bypass lists (phase 2)

These categories are spliced and never decrypted, even for opted-in devices:

- Banking and payments: paypal, stripe, monzo, barclays, hsbc, lloydsbank, natwest, santander, nationwide, revolut, wise, americanexpress, visa, mastercard.
- Health: nhs.uk, nhs.net, bupa, axahealth.
- Government: gov.uk, gov, hmrc.gov.uk.
- Certificate-pinned apps and update services: apple, icloud, mzstatic, signal, whatsapp, windowsupdate, microsoftonline.

The lists are starter lists and need DPO and owner review before any enrolment. Bypassing these categories reduces, but does not remove, the chance of seeing special category data.

## 3. What goes to SCS SIEM

- Phase 1 sends one record per handshake: time, source and destination IP and port, SNI (server name), JA3/JA4 and JA3S/JA4S fingerprints, negotiated TLS version, and, only where TLS 1.2 or older sends the certificate in the clear, certificate subject, issuer, validity and self-signed status. TLS 1.3 encrypts the certificate, so it is not recorded.
- Phase 2, if approved, would send only HTTP metadata: host, path with the query string stripped, method, status, content type and file hashes.
- **Only metadata goes to the SIEM, never bodies.** No request or response bodies, message content, cookies or credentials are stored. The proxy cache is disabled.
- SNI and destination reveal which services a device uses, and source addresses can identify a device or user, so the metadata is personal data where it relates to a person.

## 4. CA key custody (phase 2)

- The SCS internal TLS inspection root CA key was generated on the admin box. It is kept only in a mode 600 file in a mode 700 directory (/workspace/han189/secrets). It is not in any repository, log, document or email.
- Anyone holding this key could impersonate any website to a device that trusts the CA. Proposed custody: keep it offline when the proxy is not being built, limit access to named administrators, record each use, and rotate the CA if exposure is suspected.
- Phase 1 holds no keys.

## 5. Lawful basis (UK GDPR / DPA 2018)

For the DPO to decide. The proposed basis is **legitimate interests** (Article 6(1)(f)): protecting SCS systems and data by detecting malicious TLS clients, command-and-control traffic and bad certificates. A legitimate interests assessment should record purpose, necessity and the balance against staff and others whose traffic is seen.

- Phase 1 is lower intrusion because it reads only handshake metadata that is visible without decryption.
- Phase 2 is more intrusive because it reads the content of communications. It needs a stronger necessity and proportionality case, and should be limited to SCS-owned, opted-in devices.
- If any health or other special category data could be seen, an Article 9 condition would also be needed. The bypass lists are meant to avoid this.
- Transparency: staff whose SCS devices are covered should be told beforehand what is collected, why, how long it is kept and who can see it, through the staff privacy notice.
- Proposed retention: the same as other SIEM security events, with access limited to SIEM administrators. To be confirmed by the DPO.

## 6. UK interception-law considerations

For the DPO to confirm. This is not legal advice.

- Under the Investigatory Powers Act 2016, intercepting a communication in the course of its transmission in the UK is an offence unless it is done with lawful authority (for example a warrant, the consent of the sender and intended recipient, or the business-monitoring exception).
- The Investigatory Powers (Interception by Businesses etc. for Monitoring and Record-keeping Purposes) Regulations 2018 let a business intercept communications on its own systems for limited purposes, such as monitoring to detect unauthorised use and to secure the system. They require reasonable efforts to tell users that interception may happen.
- Phase 1 copies handshake metadata on SCS-owned servers. It does not read content.
- Phase 2 decrypts content, so it relies on the system being SCS's own, the devices being SCS-owned, users being informed, and the purpose being security monitoring.
- VPN customer traffic is third-party communications carried for customers. Decrypting it would not fall within SCS monitoring its own systems, so it is excluded outright. The phase 2 proxy is recommended for a separate small VM with no route from the VPN interfaces (wg0, wg-uk, wg-z) on the Swiss fort, so that a routing or firewall mistake cannot pull customer traffic into it.
- Personal devices are excluded because SCS does not control them and their users have not agreed to inspection.

## 6a. User notice (draft, for the people using SCS VPN devices)

> **Notice: security inspection of web traffic on SCS devices**
>
> Secured Cyber Solutions plans to inspect encrypted web traffic from SCS-owned devices that connect to the SCS VPNs, to detect malware, data theft and other security threats. This means the connection between your device and a website may be decrypted and checked by an SCS security proxy.
>
> We record only connection details (such as the site name, time, and file fingerprints) in SCS SIEM. We do not store page contents, messages, passwords or form entries.
>
> Traffic to banking and payment sites, health sites, government sites, and apps that do not allow inspection (such as Apple, Signal and WhatsApp services) is not decrypted.
>
> Only SIEM administrators can see these records, and they are kept no longer than other SIEM security events. Questions can go to the Data Protection Officer at privacy@sc-solutions.co.uk.

The notice must be given before any device is enrolled. The wording needs DPO approval.

## 6b. DPO sign-off

**DPO sign-off is still pending.** Daniel Jessop has not yet reviewed or approved this note. No device will be enrolled and no traffic will be decrypted or redirected until the DPO has signed off and Finnian has approved go-live.

## 7. Decisions requested from the DPO

1. Confirm the lawful basis and retention for phase 1 metadata.
2. Decide whether phase 2 may proceed at all, and if so on what conditions.
3. Review the bypass lists.
4. Approve the staff notice wording before any device is enrolled.
5. Confirm CA key custody arrangements.

## 8. Current state (26 Dec 2026)

- Phase 1 collector deployed passively on the Swiss fort and the Hetzner host. TLS metadata records from both are stored by SCS SIEM. VPN services were not changed.
- Phase 2 proxy staged on 127.0.0.1:3129 only. The opt-in list holds only the documentation placeholder 192.0.2.1, which matches no device.
- Loopback test, client 127.0.0.1 not on the opt-in list: example.com was issued by "Cloudflare TLS Issuing ECC CA 3" and www.google.com by "Google Trust Services WR2", the real site CAs, not the SCS CA. The client was spliced.
- Control test in a separate copy on 127.0.0.1:3130, with loopback listed as opted in only in that copy: example.com was issued by the SCS Internal TLS Inspection Root CA, while PayPal, nhs.uk, gov.uk and apple.com kept their public issuers (DigiCert, GlobalSign, Apple). The test copy was then stopped.
- No device enrolled. No traffic redirected. No VPN service changed.
