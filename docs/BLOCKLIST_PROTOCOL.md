# Signed blocklist (MSG_BLOCKLIST_REQ, MSG_BLOCKLIST)

Phase 37. The server hands its live incident-response blocks to agents, and an
agent logs what it would block. **Dry run only: the agent has no firewall code.**
Both sides are off by default.

## Messages

Two additive protocol v2 messages, sent only when HMAC/v2 is active.

| Type | Direction | Payload |
|---|---|---|
| `0x0E` `MSG_BLOCKLIST_REQ` | agent to server | `SSH-BLREQ/1 <device_id> <nonce>\n` |
| `0x0F` `MSG_BLOCKLIST` | server to agent | 64-byte Ed25519 signature, then the text below |

```
SSH-BLOCKLIST/1
device <device_id>
nonce <32 hex digits from the request>
<ip> <seconds left>
end <number of entries>
```

The signature covers the whole text. At most 1000 entries and 60000 bytes. The
exact rules are in `blocklist_wire.h`, which is identical on both sides.

**Compatibility.** The server only answers; it never sends a list unasked, so an
older agent sees nothing new. An older server logs `Unknown v2 msg_type: 14` for
each request, and the session carries on. Upgrade the server first.

## What the agent checks

1. The signature, against `enforcer_pubkey`, before reading anything else.
2. The device id and the nonce of its own latest request. Each nonce is used once.
3. Every line. One bad line rejects the whole list.
4. Each address. Reserved ranges, the SIEM server, the host's own addresses and
   `enforcer_allowlist` are refused and logged; the rest of the list still counts.

A rejected list changes nothing. An accepted list replaces the previous one, so
an address that is missing is released. That is how an analyst release and the
kill switch reach the agent, at the next poll. If the server goes away, blocks
lapse on the agent's own clock. While it is reconnecting that is checked once
per attempt, so a lapse can be noticed late by up to `backoff_max_ms` plus the
connect timeout.

## Setup

```
openssl genpkey -algorithm ed25519 -out blocklist.key
openssl pkey -in blocklist.key -pubout -out blocklist.pub
```

Keep `blocklist.key` on the server, readable by the service account only, and
set `blocklist_signing_key` to it. Copy `blocklist.pub` to each agent, then set
`enforcer_pubkey`, `enforcer_allowlist` and `enforcer_enabled = true`.

While the server itself is in dry run (`ir_dry_run = true`) its blocklist is
empty, so agents have nothing to log.

To replace the key, change it on the server and on every agent. Until an agent
has the new public key it rejects each list, and its current blocks lapse.

## Not done

- No firewall rules, on any platform.
- Gateway and DNS addresses are not detected. List them in `enforcer_allowlist`.
- The agent's decisions are in its own log only; they are not reported back.
- Every agent gets the same list. It is not split by tenant.
- The list is kept in memory. After an agent restart it is empty until the next
  answer.
