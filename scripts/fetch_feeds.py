#!/usr/bin/env python3
"""Download IP threat feeds and write them as SecureSeaHorse feed files.

    python3 scripts/fetch_feeds.py --out server/feeds spamhaus_drop
    python3 scripts/fetch_feeds.py --check spamhaus_drop      # writes nothing

Feeds:
  spamhaus_drop  Spamhaus DROP, IPv4 and IPv6. No key. Fetch once a day; Spamhaus
                 blocks clients that download too often, so a file younger than
                 20 hours is left alone.
  threatfox      abuse.ch ThreatFox, botnet C2 addresses of the last 7 days with
                 confidence 75 or more. Needs a free key from
                 https://auth.abuse.ch/ in the ABUSECH_AUTH_KEY variable.

Check that the terms of each source fit your use. Credit and terms are kept at
the top of each file. A source that fails, or returns something unexpected,
leaves the old file in place. Exit code 1 if any source failed.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

MAX_BYTES = 20_000_000
AGENT = "SecureSeaHorse-feed-fetcher"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect could send the key to another host."""

    def redirect_request(self, *args, **kwargs):
        return None


def http(url: str, body: dict | None = None, headers: dict | None = None) -> str:
    req = urllib.request.Request(
        url,
        data=None if body is None else json.dumps(body).encode(),
        headers={"User-Agent": AGENT, **(headers or {})},
    )
    with urllib.request.build_opener(NoRedirect).open(req, timeout=30) as r:
        data = r.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("response is too large")
    return data.decode("utf-8")


def clean(text: object) -> str:
    """One field of a feed line: no separators, comments or control characters."""
    s = "".join(c if c.isprintable() and c not in "|#" else " " for c in str(text))
    return " ".join(s.split())[:120]


def parse_drop(text: str) -> list[str]:
    """JSON Lines. The last line is metadata and says how many records there are."""
    rows, expected = [], None
    for line in text.splitlines():
        if not line.strip():
            continue
        rec = json.loads(line)
        if rec.get("type") == "metadata":
            expected = rec["records"]
            continue
        net = ipaddress.ip_network(rec["cidr"])
        rows.append(f"cidr|{net}|critical|Spamhaus DROP {clean(rec.get('sblid', ''))}||drop")
    if expected is None or expected != len(rows) or not rows:
        raise ValueError(f"incomplete list: {len(rows)} records, metadata says {expected}")
    return rows


def parse_threatfox(text: str) -> list[str]:
    doc = json.loads(text)
    if doc.get("query_status") != "ok":
        raise ValueError(f"query_status is {clean(doc.get('query_status'))}")
    rows = {}
    for rec in doc["data"]:
        if rec.get("ioc_type") != "ip:port" or rec.get("threat_type") != "botnet_cc":
            continue
        if int(rec.get("confidence_level") or 0) < 75:
            continue
        ip = ipaddress.ip_address(rec["ioc"].rsplit(":", 1)[0].strip("[]"))
        name = clean(rec.get("malware_printable") or "unknown")
        rows[ip] = f"ip|{ip}|critical|ThreatFox C2 {name}|T1071|c2"
    if not rows:
        raise ValueError("no usable records")
    return list(rows.values())


def fetch_spamhaus_drop() -> list[str]:
    rows = []
    for v in ("v4", "v6"):
        rows += parse_drop(http(f"https://www.spamhaus.org/drop/drop_{v}.json"))
    return rows


def fetch_threatfox() -> list[str]:
    key = os.environ.get("ABUSECH_AUTH_KEY", "").strip()
    if not key:
        raise ValueError("ABUSECH_AUTH_KEY is not set")
    return parse_threatfox(http(
        "https://threatfox-api.abuse.ch/api/v1/",
        {"query": "get_iocs", "days": 7},
        {"Auth-Key": key, "Content-Type": "application/json"},
    ))


FEEDS = {  # name: (fetch, minimum age in hours before fetching again, credit)
    "spamhaus_drop": (fetch_spamhaus_drop, 20,
                      "(c) The Spamhaus Project SLU, https://www.spamhaus.org/drop/terms/"),
    "threatfox": (fetch_threatfox, 0.25,
                  "abuse.ch ThreatFox, https://abuse.ch/terms-of-use/"),
}


def write_feed(path: Path, rows: list[str], credit: str) -> None:
    """Replace the file in one step, so the server never reads half of it."""
    stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    body = f"# Source: {credit}\n# Fetched: {stamp}\n" + "\n".join(rows) + "\n"
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=path.stem, suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            f.write(body)
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Download IP threat feeds.")
    ap.add_argument("feeds", nargs="+", choices=sorted(FEEDS))
    where = ap.add_mutually_exclusive_group(required=True)
    where.add_argument("--out", type=Path, help="the server's feeds_dir")
    where.add_argument("--check", action="store_true", help="fetch and parse only")
    args = ap.parse_args(argv)

    failed = False
    for name in args.feeds:
        fetch, min_age_h, credit = FEEDS[name]
        try:
            path = args.out / f"{name}.csv" if args.out else None
            if path and path.exists() and 0 <= time.time() - path.stat().st_mtime < min_age_h * 3600:
                print(f"{name}: fetched recently, left alone")
                continue
            rows = fetch()
            if path:
                write_feed(path, rows, credit)
            print(f"{name}: {len(rows)} entries" + (f" -> {path}" if path else ", nothing written"))
        except Exception as e:  # one bad source must not stop the others
            print(f"{name}: FAILED, nothing changed: {type(e).__name__}: {e}", file=sys.stderr)
            failed = True
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
