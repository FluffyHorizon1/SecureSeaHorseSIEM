#!/usr/bin/env python3
"""Runs the same made-up traffic and rules through this sensor and Suricata.

Each conversation has a client address of its own, so an alert is known by that
address and the rule. In some of them, packets come twice or in the wrong order.

  python3 compare_with_suricata.py make DIR [SEED]
  cd DIR
  seahorse-sensor --config sensor.conf --read traffic.pcap > ours.json
  suricata -r traffic.pcap -S test.rules -l . --runmode single \\
      --set packet-alert-max=255
  python3 compare_with_suricata.py compare ours.json eve.json

It fails if Suricata alerts on something that the sensor misses, or not at all.
The sensor has some alerts that Suricata 7.0.10 does not have, all of them on
purpose:

- Suricata refuses `nocase` with `http.host`, and a rule whose contents are
  longer than its `dsize` allows, even if one of them must not be there.
- Suricata gives up after the first place where a content is found if the next
  one has a position of its own, although a later one depends on that place.
- Suricata looks at a stream every 2560 bytes, after a web request and at its
  end, and misses what lies across two looks. The sensor also looks whenever the
  other side answers, so `content:!` and `isdataat:!` are decided earlier, and
  `offset` and `depth` count from there as well.
- Suricata wants an unusual flag as well for `flags:*RU`.
- Suricata does not turn a host into lower case if it comes with a port, makes
  one name out of two `Host` headers, prefers the host in the request line to
  the header, and ends a path at a space.

Two kinds of alerts only Suricata has, and they are counted apart:

- It looks at a packet that comes again by itself, so what must not follow is
  absent if that packet ends before it. The sensor goes by the bytes that did
  follow.
- Its `offset` and `depth` count from where it last stopped looking. If a client
  sends two requests at once, that can be in the middle of the second.
"""

import json
import random
import struct
import sys
from pathlib import Path

SERVER = "192.168.1.10"
FIN, SYN, RST, PSH, ACK = 1, 2, 4, 8, 16


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def address(text):
    return bytes(int(part) for part in text.split("."))


class Capture:
    """Collects packets, and knows the time."""

    def __init__(self):
        self.records = [struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1)]
        self.time = 1_800_000_000_000_000
        self.clients = {}

    def client(self, label):
        n = len(self.clients)
        ip = f"198.{18 + (n >> 16)}.{n >> 8 & 255}.{n & 255}"
        self.clients[ip] = label
        return ip

    def ip(self, src, dst, proto, body):
        self.time += 500
        head = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(body), 1, 0x4000, 64, proto, 0,
                           address(src), address(dst))
        head = head[:10] + struct.pack("!H", checksum(head)) + head[12:]
        frame = bytes.fromhex("0200000000020200000000010800") + head + body
        self.records.append(struct.pack("<IIII", self.time // 1_000_000, self.time % 1_000_000,
                                        len(frame), len(frame)) + frame)

    def tcp(self, src, dst, seq, ack, flags, data=b"", options=b""):
        head = struct.pack("!HHIIBBHHH", src[1], dst[1], seq & 0xFFFFFFFF, ack & 0xFFFFFFFF,
                           0x50 + len(options) * 4, flags, 65535, 0, 0) + options
        pseudo = address(src[0]) + address(dst[0]) + struct.pack("!BBH", 0, 6, len(head) + len(data))
        head = head[:16] + struct.pack("!H", checksum(pseudo + head + data)) + head[18:]
        self.ip(src[0], dst[0], 6, head + data)

    def udp(self, src, dst, data):
        self.ip(src[0], dst[0], 17, struct.pack("!HHHH", src[1], dst[1], 8 + len(data), 0) + data)

    def icmp(self, src, dst, kind, code, data):
        body = struct.pack("!BBHHH", kind, code, 0, 1, 1) + data
        body = body[:2] + struct.pack("!H", checksum(body)) + body[4:]
        self.ip(src, dst, 1, body)

    def conversation(self, label, port, turns, rng, server=SERVER):
        """`turns` is a list of ("c" or "s", list of pieces)."""
        mixed, stamps = rng.random() < 0.4, rng.random() < 0.5
        client = (self.client(label + (" mixed" if mixed else "")), 40000)
        server = (server, port)
        seq = {"c": rng.randrange(1 << 32), "s": rng.randrange(1 << 32)}
        clock = {"c": rng.randrange(1 << 32), "s": rng.randrange(1 << 32)}
        latest = {"c": 0, "s": 0}
        ends = {"c": (client, server), "s": (server, client)}

        def send(who, flags, data=b"", ahead=0):
            other = "s" if who == "c" else "c"
            latest[who] = clock[who] + self.time // 1000 & 0xFFFFFFFF
            options = struct.pack("!BBBBII", 1, 1, 8, 10, latest[who], latest[other])
            if flags & SYN:
                options += b"\1\3\3\7"
            self.tcp(*ends[who], seq[who] + ahead, seq[other] if flags & ACK else 0, flags, data,
                     options if stamps else b"")

        send("c", SYN)
        seq["c"] += 1
        send("s", SYN | ACK)
        seq["s"] += 1
        send("c", ACK)
        for who, pieces in turns:
            other = "s" if who == "c" else "c"
            start, parts = seq[who], []
            for piece in pieces:
                parts.append((sum(len(part) for _, part in parts), piece))
            whole = b"".join(pieces)
            if mixed:
                # Some packets come again, not always cut the same way.
                for _ in range(rng.randrange(3)):
                    at = rng.randrange(len(whole))
                    parts.append((at, whole[at:at + rng.randint(1, 30)]))
                rng.shuffle(parts)
            arrived = set()
            for at, piece in parts:
                seq[who] = start
                send(who, PSH | ACK, piece, at)
                arrived.update(range(at, at + len(piece)))
                while seq[who] - start in arrived:
                    seq[who] += 1
                send(other, ACK)
            assert seq[who] == start + len(whole)
        for who in "cs":
            send(who, FIN | ACK)
            seq[who] += 1
        send("c", ACK)


def split(data, rng, most=4):
    cuts = sorted(rng.randrange(len(data) + 1) for _ in range(rng.randrange(most)))
    pieces = [data[a:b] for a, b in zip([0, *cuts], [*cuts, len(data)])]
    return [p for p in pieces if p]


def quote(data):
    return "".join(f"|{b:02x}|" if b < 32 or b > 126 or chr(b) in '";:\\|' else chr(b) for b in data)


def random_content(rng, first):
    data = bytes(rng.choice(b"abAB") for _ in range(rng.randint(1, 4)))
    negated = not first and rng.random() < 0.2
    text = f'content:{"!" if negated else ""}"{quote(data)}";'
    if rng.random() < 0.3:
        text += " nocase;"
    kind = rng.random()
    if kind < 0.2:
        text += f" offset:{rng.randrange(8)};"
    elif kind < 0.4:
        text += f" depth:{len(data) + rng.randrange(8)};"
    elif kind < 0.5:
        text += f" offset:{rng.randrange(4)}; depth:{len(data) + rng.randrange(8)};"
    elif not first:
        if kind < 0.75:
            text += f" distance:{rng.randrange(-1, 6)};"
        if kind > 0.65:
            text += f" within:{len(data) + rng.randrange(8)};"
    return text


def rules(rng):
    out = []

    def add(header, options, action="alert"):
        sid = len(out) + 1
        out.append(f'{action} {header} (msg:"rule {sid}"; {options} sid:{sid}; rev:1;)')

    for _ in range(150):
        contents = [random_content(rng, i == 0) for i in range(rng.randint(1, 4))]
        extra = rng.choice(["", "", "", f"dsize:<{rng.randrange(5, 40)};", "isdataat:!2,relative;",
                            f"isdataat:{rng.randrange(20)};", "isdataat:3,relative;"])
        proto = rng.choice(["tcp", "tcp", "udp", "ip"])
        add(f"{proto} any any -> any any", " ".join(contents) + extra)

    any_port = "any any -> any any"
    for name in ["dns.query", "tls.sni", "http.host"]:
        proto = name.split(".")[0]
        for options in ['content:"evil.example";', 'content:"evil.example"; startswith; endswith;',
                        'dotprefix; content:".evil.example"; endswith;', 'content:"evil"; nocase;',
                        'content:"evil.example"; bsize:12;', 'content:"example"; content:!"evil";',
                        'to_lowercase; content:"evil.example";', 'bsize:14<>20; content:"e";']:
            add(f"{proto} {any_port}", f"{name}; {options}")
    for options in ['content:"/evil";', 'content:"/evil"; endswith;', 'content:"/a/evil";',
                    'content:"../";', 'content:"%";', 'content:"?q=evil";', 'content:"//";',
                    'content:"/a b";', 'content:"/"; bsize:1;']:
        add(f"http {any_port}", f"http.uri; {options}")
    add(f"http {any_port}", 'http.method; content:"POST"; http.uri; content:"evil";')
    add(f"http {any_port}", 'http.method; content:"GET"; http.user_agent; content:!"curl";')
    add(f"http {any_port}", 'http.user_agent; content:"curl"; startswith;')
    for options in ['http.uri; content:"/a/";', 'http.uri; content:"/a/"; startswith;',
                    'http.uri; content:"/a/"; endswith;', 'http.host; content:"c.example";',
                    'http.host; content:"c.example"; bsize:9;', 'http.host; content:"d.example";',
                    'http.host; content:!"zz"; http.uri; content:"a";',
                    'http.method; content:"GET";', 'http.method; content:"get";',
                    'http.method; content:"XYZ";']:
        add(f"http {any_port}", options)
    add("http any any -> any 80", 'http.uri; content:"/evil";')
    add("http any any -> any !80", 'http.uri; content:"/evil";')
    add("http any any -> $EXTERNAL_NET any", 'http.uri; content:"/evil";')
    add("http $EXTERNAL_NET any -> $HOME_NET any", 'flow:established,to_server; http.uri; content:"/evil";')
    add("tcp any any -> any 80", 'flow:to_server; content:"GET "; depth:4;')
    add("tcp any any -> any 80", 'flow:to_client,established; content:"200 OK"; depth:20;')
    add("tcp any 80 -> any any", 'content:"HTTP/1.1"; startswith; content:"evil"; distance:0;')
    add("tcp any any <> any 80", 'content:"evil";')
    add("tcp any any -> any any", "flags:S;")
    add("tcp any any -> any any", "flags:SA;")
    add("tcp any any -> any any", "flags:+F;")
    add("tcp any any -> any any", "flags:*RU;")
    add("tcp any any -> any any", "flags:!A;")
    add("tcp any any -> any any", "flags:0;")
    add("tcp any any -> any any", "flags:S,CE;")
    add("tcp any any -> any [20:25,!22]", "flags:S;")
    add("icmp any any -> any any", "itype:8;")
    add("icmp any any -> any any", "itype:>8; icode:1;")
    add("icmp any any -> any any", "itype:0<>9; icode:0;")
    add("icmp any any -> any any", 'content:"abab"; depth:6;')
    add("icmp any any -> any any", "dsize:4<>9;")
    add("udp any any -> any any", "dsize:0;")
    add("udp any any -> any [9,99:100]", "dsize:>=3;")
    add("udp any any -> any any", "dsize:!5;")
    add("udp any any -> any any", 'flow:to_client; content:"a";')
    add("udp any any -> any any", 'flow:established; content:"a";')
    add("udp any any -> any any", 'content:"a"; threshold:type both, track by_src, count 3, seconds 60;')
    add("udp any any -> any any", 'content:"a"; detection_filter:track by_src, count 2, seconds 60;')
    add("ip [198.18.0.0/24,!198.18.0.7] any -> any any", 'content:"a";')
    add("ip [198.18.0.0-198.18.0.9] any -> any any", 'content:"a";')
    add("tcp any any -> any any", 'content:"AB|3b 22|"; nocase;')
    return out


def dns(name, response=False, code=0):
    flags = 0x8180 | code if response else 0x0100
    labels = b"".join(bytes([len(p)]) + p.encode() for p in name.split("."))
    return struct.pack("!HHHHHH", 7, flags, 1, 0, 0, 0) + labels + struct.pack("!BHH", 0, 1, 1)


def client_hello(name):
    raw = name.encode()
    ext = struct.pack("!HHHBH", 0, len(raw) + 5, len(raw) + 3, 0, len(raw)) + raw
    ext += bytes.fromhex("002b0003020304")
    body = b"\3\3" + bytes(32) + b"\0" + b"\0\2\x13\1" + b"\1\0" + struct.pack("!H", len(ext)) + ext
    message = b"\1" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\3\1" + struct.pack("!H", len(message)) + message


# A web server may accept these, so they are requests for the sensor as well.
ODD_REQUESTS = [
    b"GET http://c.example/a/ HTTP/1.1\r\nUser-Agent: x\r\n\r\n",
    b"GET http://c.example/a/ HTTP/1.1\r\nHost: d.example\r\n\r\n",
    b"GET http://c.example:8080/a/ HTTP/1.1\r\n\r\n",
    b"GET http://u:p@c.example/a/ HTTP/1.1\r\n\r\n",
    b"GET HTTP://C.EXAMPLE/a/ HTTP/1.1\r\n\r\n",
    b"GET /a/ HTTP/1.1\r\n\r\n",
    b"GET /a/ HTTP/1.1\r\nHost: c.example\r\nHost: d.example\r\n\r\n",
    b"GET /a/ HTTP/1.1\r\nHost: \r\n\r\n",
    b"GET /a/ HTTP/1.1\r\nHost : c.example\r\n\r\n",
    b"GET /a/ HTTP/1.1\r\nHost:\r\n c.example\r\n\r\n",
    b"GET /a/ HTTP/1.1\nHost: c.example\n\n",
    b"\r\n\r\nGET /a/ HTTP/1.1\r\nHost: c.example\r\n\r\n",
    b"GET /a/ HTTP/1.1\r\nHost: c.example.\r\n\r\n",
    b"GET\t/a/\tHTTP/1.1\r\nHost: c.example\r\n\r\n",
    b"GET /a/\r\n",
    b"GET  /a/ HTTP/1.1\r\nHost: c.example\r\n\r\n",
    b"GET /x y/a/ HTTP/1.1\r\nHost: c.example\r\n\r\n",
    b"GET /a/ HTTP/1.1\r\nHost: c.exa\0mple\r\n\r\n",
    b"get /a/ HTTP/1.1\r\nHost: c.example\r\n\r\n",
    b"XYZ /a/ HTTP/1.1\r\nHost: c.example\r\n\r\n",
    b"OPTIONS * HTTP/1.1\r\nHost: c.example\r\n\r\n",
    b"CONNECT c.example:443 HTTP/1.1\r\nHost: c.example:443\r\n\r\n",
    b"GET /x%c0%afa/ HTTP/1.1\r\nHost: c.example\r\n\r\n",
    b"GET /%u0061/ HTTP/1.1\r\nHost: c.example\r\n\r\n",
    b"GET /%2561/ HTTP/1.1\r\nHost: c.example\r\n\r\n",
    b"GET /a/%00b HTTP/1.1\r\nHost: c.example\r\n\r\n",
    b"GET /a/#b HTTP/1.1\r\nHost: c.example\r\n\r\n",
    b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n5;x=y\r\nabcde\r\n0\r\n\r\n"
    b"GET /a/ HTTP/1.1\r\nHost: c.example\r\n\r\n",
]


def traffic(rng):
    cap = Capture()
    text = lambda n: bytes(rng.choice(b"abAB.") for _ in range(n))
    for i in range(400):
        turns = []
        for _ in range(rng.randint(1, 3)):
            turns.append((rng.choice("cs"), split(text(rng.randint(1, 60)), rng)))
        cap.conversation(f"tcp {i} {turns}", rng.choice([9, 4444]), turns, rng)
    for i in range(300):
        client = (cap.client(f"udp {i}"), 30000)
        for _ in range(rng.randint(1, 4)):
            pair = [client, (SERVER, rng.choice([9, 99, 7777]))]
            cap.udp(*pair, text(rng.randint(0, 40)))
            if rng.random() < 0.4:
                cap.udp(*reversed(pair), text(rng.randint(0, 40)))
    names = ["evil.example", "www.evil.example", "notevil.example", "EVIL.example", "evil.example.org",
             "good.example", "a.b.c.d.example"]
    for name in names:
        client = (cap.client(f"dns {name}"), 30000)
        cap.udp(client, (SERVER, 53), dns(name))
        cap.udp((SERVER, 53), client, dns(name, True, 3))
        for port in (443, 8443):
            hello = client_hello(name)
            for pieces in ([hello], split(hello, rng), [hello[:3], hello[3:]]):
                cap.conversation(f"tls {name} {port}", port, [("c", pieces), ("s", [b"\x15\3\3\0\2\2\x28"])], rng)
        for port in (80, 8080):
            request = f"GET / HTTP/1.1\r\nHost: {name}\r\nUser-Agent: curl/8\r\n\r\n".encode()
            cap.conversation(f"http {name} {port}", port, [("c", split(request, rng))], rng)
            if name.islower():
                request = request.replace(name.encode(), name.encode() + b":%d" % port)
                cap.conversation(f"http {name}:{port}", port, [("c", split(request, rng))], rng)
    answer = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nevil"
    for uri in ["/", "/evil", "/%65vil", "/a/../evil", "/a//evil", "/a/./evil", "/evil?q=1", "/x?q=evil",
                "/a%20b", "/a\\evil", "/EVIL", "//", "/a/b/../../evil", "/%2e%2e/evil", "/100%", "/a%2fevil",
                "/x?q=%65vil", "http://a.example/evil"]:
        for method, agent in [("GET", "curl/8"), ("POST", "x"), ("GET", None)]:
            head = f"{method} {uri} HTTP/1.1\r\nHost: a.example\r\n"
            if agent:
                head += f"User-Agent: {agent}\r\n"
            body = b"q=evil" if method == "POST" else b""
            if body:
                head += f"Content-Length: {len(body)}\r\n"
            request = head.encode() + b"\r\n" + body
            port = rng.choice([80, 8000])
            cap.conversation(f"http {method} {uri} {agent}", port,
                             [("c", split(request, rng)), ("s", split(answer, rng))], rng)
            first = b"GET /first HTTP/1.1\r\nHost: b.example\r\nUser-Agent: curl\r\n\r\n"
            cap.conversation(f"http second {method} {uri} {agent}", port,
                             [("c", [first]), ("s", [answer]), ("c", split(request, rng)),
                              ("s", [answer])], rng)
            cap.conversation(f"http pipelined {method} {uri} {agent}", port,
                             [("c", split(first + request, rng)), ("s", [answer + answer])], rng)
    for request in ODD_REQUESTS:
        cap.conversation(f"http {request}", 80, [("c", [request]), ("s", [answer])], rng)
    for flags in [0, SYN, SYN | ACK, FIN, RST, ACK, FIN | ACK, 0x29, 0x3F, SYN | 0xC0]:
        for port in (21, 22, 25, 26):
            client = cap.client(f"flags {flags:#x} {port}")
            cap.tcp((client, 40000), (SERVER, port), 1, 0, flags)
    for kind, code in [(8, 0), (0, 0), (3, 1), (11, 1), (13, 0), (5, 1)]:
        for data in (b"", b"xxabab", b"xxxabab"):
            cap.icmp(cap.client(f"icmp {kind} {code} {data}"), SERVER, kind, code, data)
    return cap


def make(folder, seed):
    rng = random.Random(seed)
    folder.mkdir(parents=True, exist_ok=True)
    cap = traffic(rng)
    (folder / "traffic.pcap").write_bytes(b"".join(cap.records))
    (folder / "clients.json").write_text(json.dumps(cap.clients), encoding="utf-8")
    (folder / "test.rules").write_text("\n".join(rules(rng)) + "\n", encoding="utf-8")
    (folder / "sensor.conf").write_text(
        "rule_files = test.rules\nhome_net = [192.168.0.0/16,10.0.0.0/8,172.16.0.0/12]\n"
        "alerts_per_second = 100000\n", encoding="utf-8")


def alerts(path):
    found = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        event = json.loads(line)
        if event["event_type"] == "alert":
            client = event["src_ip"] if event["src_ip"] != SERVER else event["dest_ip"]
            found.add((client, event["alert"]["signature_id"]))
    return found


def explained(label, rule):
    again = label.endswith(" mixed") and "content:!" in rule
    middle = " pipelined " in label and ("offset:" in rule or "depth:" in rule)
    return again or middle


def compare(ours_path, theirs_path):
    folder = ours_path.parent
    clients = json.loads((folder / "clients.json").read_text(encoding="utf-8"))
    lines = (folder / "test.rules").read_text(encoding="utf-8").splitlines()
    ours, theirs = alerts(ours_path), alerts(theirs_path)
    missed = {(client, sid) for client, sid in theirs - ours
              if not explained(clients[client], lines[sid - 1])}
    print(f"{len(ours & theirs)} alerts in both, {len(ours - theirs)} only ours, "
          f"{len(missed)} only Suricata, and {len(theirs - ours - missed)} "
          "more for a known reason")
    if not theirs:
        print("Suricata has not alerted at all, so this says nothing")
        return False
    for title, rest in (("only ours", ours - theirs), ("only Suricata", missed)):
        by_rule = {}
        for client, sid in sorted(rest):
            by_rule.setdefault(sid, []).append(clients[client])
        for sid, labels in sorted(by_rule.items()):
            print(f"\n{title}: {lines[sid - 1]}")
            for label in labels[:4]:
                print(f"    {label}")
            if len(labels) > 4:
                print(f"    ... and {len(labels) - 4} more")
    return not missed


if __name__ == "__main__":
    if len(sys.argv) in (3, 4) and sys.argv[1] == "make":
        make(Path(sys.argv[2]), int((sys.argv[3:] or ["4"])[0]))
    elif len(sys.argv) == 4 and sys.argv[1] == "compare":
        sys.exit(0 if compare(Path(sys.argv[2]), Path(sys.argv[3])) else 1)
    else:
        sys.exit(__doc__)
