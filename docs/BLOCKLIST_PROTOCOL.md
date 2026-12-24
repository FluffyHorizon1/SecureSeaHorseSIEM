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
<ip or CIDR> <seconds left>
end <number of entries>
```

The signature covers the whole text. At most 10000 entries and 600000 bytes. The
exact rules are in `blocklist_wire.h`, which is identical on both sides.

**Compatibility.** The server only answers; it never sends a list unasked, so an
older agent sees nothing new. An older server logs `Unknown v2 msg_type: 14` for
each request, and the session carries on. Upgrade the server first.

## What the agent checks

1. The signature, against `enforcer_pubkey`, before reading anything else.
2. The device id and the nonce of its own latest request. Each nonce is used once.
3. Every line. One bad line rejects the whole list.
4. Each entry. Anything that touches a reserved range, the SIEM server, the
   host's own addresses or `enforcer_allowlist` is refused and logged, and so is
   a range that is too wide (IPv4 wider than /10, IPv6 wider than /19) or covers
   internal addresses. The rest of the list still counts.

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

## Rules from threat feeds (Phase 38)

Feeds named in `feed_block_sources` are compiled into block rules and added to
the list after the incident blocks. The setting is empty by default, so loading a
feed for matching never makes it block.

- Only IP and CIDR entries at `feed_block_min_severity` or above are used.
  Agents have nothing to block domains, URLs or hashes with.
- An entry is held back, whole, if it touches a reserved or internal range or
  `ir_allowlist`, or is too wide. `GET /api/ir/feed-rules` lists what was held.
- A feed gives no rules at all if it has more than `feed_block_max_entries`
  entries, covers more than 1/64 of IPv4 or 1/512 of IPv6, or was last updated
  more than `feed_block_max_age_h` hours ago.
- `ir_dry_run` and the kill switch hold feed rules back like any other block.
  `ir_max_actions` does not apply to them; the limits above do.
- A rule disappears at the agent's next poll after it leaves the feed. If the
  server is unreachable, it lapses within an hour.
- To exempt an address, add it to `ir_allowlist` and restart the server. The
  release button only works on incident blocks.

`scripts/fetch_feeds.py` writes feed files. Run it from cron or Task Scheduler
as a user that may write to `feeds_dir`:

```
python3 scripts/fetch_feeds.py --out /path/to/feeds spamhaus_drop
```

It supports `spamhaus_drop` (no key, once a day) and `threatfox` (free key in
`ABUSECH_AUTH_KEY`). A ThreatFox rule blocks the whole address, not one port, and
some of those addresses are shared hosting. Read each source's terms first.

## Not done

- No firewall rules, on any platform.
- Gateway and DNS addresses are not detected. List them in `enforcer_allowlist`.
- The agent's decisions are in its own log only; they are not reported back.
- Every agent gets the same list. It is not split by tenant.
- The whole list is sent on every poll, up to 600 KB. Raise `enforcer_poll_s` if
  that matters.
- The list is kept in memory. After an agent restart it is empty until the next
  answer.
