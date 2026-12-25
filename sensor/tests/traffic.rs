//! Whole conversations in, events out.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

mod common;

use common::*;
use seahorse_sensor::config::Config;
use seahorse_sensor::engine::Engine;
use std::path::Path;

const CLIENT: &str = "198.51.100.7";
const SERVER: &str = "192.168.1.10";

fn rule(sid: u32, header: &str, options: &str) -> String {
    format!("alert {header} (msg:\"rule {sid}\"; {options} sid:{sid}; rev:1;)\n")
}

#[test]
fn finds_a_pattern_however_it_is_split() {
    let rules = rule(1, "tcp any any -> $HOME_NET any", "content:\"evil pattern\";");
    let data = b"some evil pattern here";
    for cut in 0..=data.len() {
        for order in [[0, 1], [1, 0]] {
            let mut net = Net::new(&rules);
            let conn = Conn::open(&mut net, (CLIENT, 40000), (SERVER, 8000));
            let (a, b) = data.split_at(cut);
            let pieces = [conn.up(ACK, 0, a), conn.up(ACK, cut as u32, b)];
            for i in order {
                net.frame(&pieces[i]);
            }
            assert_eq!(net.alerts(), [1], "{cut} {order:?}");
        }
    }
}

#[test]
fn alert_says_who_and_what() {
    let mut net = Net::with(
        "sensor_name = lab\ninterface = eth0",
        "drop tcp any any -> $HOME_NET 80 (msg:\"bad \\\"thing\\\"\"; flow:established,to_server; \
         http.uri; content:\"/evil\"; classtype:web; priority:1; gid:5; sid:7; rev:3;)",
    );
    let mut conn = Conn::open(&mut net, (CLIENT, 40000), (SERVER, 80));
    conn.say(&mut net, b"GET /evil?token=secret HTTP/1.1\r\nHost: Shop.example\r\n\r\n");
    let alerts = net.of_type("alert");
    assert_eq!(alerts.len(), 1);
    let a = alerts[0];
    assert_eq!(a.text("src_ip"), CLIENT);
    assert_eq!(a.number("src_port"), 40000.0);
    assert_eq!(a.text("dest_ip"), SERVER);
    assert_eq!(a.number("dest_port"), 80.0);
    assert_eq!(a.text("proto"), "TCP");
    assert_eq!(a.text("direction"), "to_server");
    assert_eq!(a.text("alert.signature"), "bad \"thing\"");
    assert_eq!(a.text("alert.category"), "web");
    assert_eq!(a.number("alert.severity"), 1.0);
    assert_eq!(a.number("alert.gid"), 5.0);
    assert_eq!(a.number("alert.rev"), 3.0);
    assert_eq!(a.text("alert.action"), "allowed");
    assert_eq!(a.text("alert.requested_action"), "drop");
    assert_eq!(a.text("app_proto"), "http");
    assert_eq!(a.text("http.hostname"), "shop.example");
    assert_eq!(a.text("host"), "lab");
    assert_eq!(a.text("in_iface"), "eth0");
    assert!(a.flag("flow.handshake"));
    net.finish();
    // What the user sent stays on the sensor.
    assert!(!format!("{:?}", net.events).contains("secret"));
}

#[test]
fn a_rule_alerts_once_a_minute_per_connection() {
    let mut net = Net::new(&rule(1, "tcp any any -> any any", "content:\"evil\";"));
    let mut first = Conn::open(&mut net, (CLIENT, 40000), (SERVER, 8000));
    for _ in 0..5 {
        first.say(&mut net, b"evil");
    }
    assert_eq!(net.alerts(), [1]);
    assert_eq!(net.engine.counts().alerts_repeated, 4);
    let mut second = Conn::open(&mut net, (CLIENT, 40001), (SERVER, 8000));
    second.say(&mut net, b"evil");
    assert_eq!(net.alerts(), [1, 1]);
    net.wait(61);
    first.say(&mut net, b"good");
    assert_eq!(net.alerts(), [1, 1], "old bytes do not count again");
    first.say(&mut net, b"evil");
    assert_eq!(net.alerts(), [1, 1, 1]);
}

#[test]
fn counts_attempts_from_one_source() {
    let options = "flags:S,CE; threshold:type both, track by_src, count 5, seconds 60;";
    let mut net = Net::new(&rule(1, "tcp any any -> $HOME_NET 22", options));
    for port in 0..4 {
        net.frame(&Conn::new((CLIENT, 40000 + port), (SERVER, 22)).up(SYN, 0, b""));
        net.frame(&Conn::new(("198.51.100.8", 40000 + port), (SERVER, 22)).up(SYN, 0, b""));
    }
    assert_eq!(net.alerts(), []);
    for port in 4..20 {
        net.frame(&Conn::new((CLIENT, 40000 + port), (SERVER, 22)).up(SYN, 0, b""));
    }
    assert_eq!(net.alerts(), [1]);
    assert_eq!(net.of_type("alert")[0].text("src_ip"), CLIENT);
}

#[test]
fn reads_every_http_request_in_a_connection() {
    let rules = rule(1, "http any any -> any any", "http.uri; content:\"/evil\"; endswith;")
        + &rule(2, "tcp any any -> any 80", "content:\"POST \"; depth:5;")
        + &rule(3, "http any any -> any any", "http.host; content:\"bad.example\"; bsize:11;")
        + &rule(
            4,
            "http any any -> any any",
            "http.user_agent; content:\"curl\"; startswith; nocase; http.method; content:\"POST\";",
        );
    let mut net = Net::new(&rules);
    let mut conn = Conn::open(&mut net, (CLIENT, 40000), (SERVER, 80));
    conn.say(&mut net, b"GET / HTTP/1.1\r\nHost: a.example\r\nUser-Agent: Curl/8\r\n\r\n");
    conn.answer(&mut net, b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    assert_eq!(net.alerts(), []);
    // Two requests at once, the second in pieces and with its path in disguise.
    conn.say(&mut net, b"GET /x HTTP/1.1\r\n\r\nPOST /%65v");
    conn.say(
        &mut net,
        b"il HTTP/1.1\r\nUser-Agent: CURL/8\r\nContent-Length: 5\r\nHost: BAD.example:80\r\n",
    );
    conn.say(&mut net, b"\r\nabcde");
    let mut alerts = net.alerts();
    alerts.sort_unstable();
    assert_eq!(alerts, [1, 3, 4]);
    conn.answer(&mut net, b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    conn.say(&mut net, b"POST / HTTP/1.1\r\n\r\n");
    assert_eq!(net.alerts().len(), 4, "a position counts from the start of a packet too");
}

#[test]
fn names_in_tls_and_dns() {
    let rules = rule(
        1,
        "tls any any -> any any",
        "tls.sni; dotprefix; content:\".evil.example\"; endswith;",
    ) + &rule(
        2,
        "dns any any -> any 53",
        "dns.query; dotprefix; content:\".evil.example\"; nocase; endswith;",
    );
    let mut net = Net::new(&rules);
    for (port, name, hit) in [
        (1, "evil.example", true),
        (2, "www.evil.example", true),
        (3, "notevil.example", false),
        (4, "evil.example.org", false),
    ] {
        let before = net.alerts().len();
        let mut conn = Conn::open(&mut net, (SERVER, 40000 + port), (CLIENT, 443));
        conn.say(&mut net, &client_hello(name));
        net.udp((SERVER, 50000 + port), ("8.8.8.8", 53), &dns(name, [1, 0]));
        assert_eq!(net.alerts().len() - before, if hit { 2 } else { 0 }, "{name}");
    }
    let alerts = net.of_type("alert");
    assert_eq!(alerts[0].text("tls.sni"), "evil.example");
    let Some(Json::List(queries)) = alerts[1].get("dns.query") else { panic!() };
    assert_eq!(queries[0].text("rrname"), "evil.example");

    net.udp(("8.8.8.8", 53), (SERVER, 50001), &dns("evil.example", [0x81, 0x83]));
    net.finish();
    let flow = |port: f64| {
        let flows = net.of_type("flow");
        (*flows.iter().find(|f| f.number("src_port") == port).unwrap()).clone()
    };
    let asked = flow(50001.0);
    assert_eq!(asked.text("app_proto"), "dns");
    assert_eq!(asked.number("dns.queries"), 1.0);
    assert_eq!(asked.number("dns.nxdomain"), 1.0);
    assert_eq!(
        asked.get("dns.rrnames"),
        Some(&Json::List(vec![Json::Text("evil.example".into())]))
    );
    assert_eq!(flow(40002.0).text("tls.sni"), "www.evil.example");
}

#[test]
fn waits_before_saying_that_something_is_absent() {
    let options = "content:\"LOGIN\"; content:!\"PASS\";";
    let rules = rule(1, "tcp any any -> any any", options);
    // The word comes in a later packet.
    let mut net = Net::new(&rules);
    let mut conn = Conn::open(&mut net, (CLIENT, 40000), (SERVER, 21));
    conn.say(&mut net, b"LOGIN bob ");
    conn.say(&mut net, b"PASS x\r\n");
    conn.answer(&mut net, b"ok");
    net.finish();
    assert_eq!(net.alerts(), []);
    // It does not come: known when the server answers, or at the end.
    for answer in [true, false] {
        let mut net = Net::new(&rules);
        let mut conn = Conn::open(&mut net, (CLIENT, 40000), (SERVER, 21));
        conn.say(&mut net, b"LOGIN bob\r\n");
        assert_eq!(net.alerts(), []);
        if answer {
            conn.answer(&mut net, b"ok");
            assert_eq!(net.alerts(), [1]);
        }
        net.finish();
        assert_eq!(net.alerts(), [1]);
    }
}

#[test]
fn follows_a_rule_through_a_dialogue() {
    let rules =
        rule(1, "tcp any any -> any 21", "content:\"USER root\"; content:\"PASS\"; distance:0;")
            + &rule(2, "tcp any any -> any 21", "content:\"quit\"; endswith;");
    let mut net = Net::new(&rules);
    let mut conn = Conn::open(&mut net, (CLIENT, 40000), (SERVER, 21));
    for (command, answer) in [("USER root\r\n", "331 go on\r\n"), ("NOOP\r\n", "200\r\n")] {
        conn.say(&mut net, command.as_bytes());
        conn.answer(&mut net, answer.as_bytes());
    }
    assert_eq!(net.alerts(), []);
    conn.say(&mut net, b"PASS x\r\n");
    assert_eq!(net.alerts(), [1]);
    // The end of a message, which no packet shows by itself.
    conn.say(&mut net, b"qu");
    conn.say(&mut net, b"it");
    assert_eq!(net.alerts(), [1]);
    conn.answer(&mut net, b"221");
    assert_eq!(net.alerts(), [1, 2]);
}

#[test]
fn finds_every_request_in_a_row() {
    let rules = rule(1, "http any any -> any any", "http.uri; content:\"/evil\";")
        + &rule(2, "http any any -> any any", "http.host; content:\"evil.example\";")
        + &rule(
            3,
            "http any any -> any any",
            "http.uri; content:\"/two\"; threshold:type threshold, track by_src, count 2, seconds 9;",
        );
    let evil = "GET /evil HTTP/1.1\r\n\r\n";
    for before in [
        "GET / HTTP/1.1\r\n\r\n",
        "POST / HTTP/1.1\r\nContent-Length: 30\r\n\r\nGET /evil HTTP/1.1\r\nnot this one",
        "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n\
         5;a=b\r\nabcde\r\n14\r\nGET /evil HTTP/1.1\r\n\r\n0\r\nA: b\r\n\r\n",
    ] {
        let text = [before, evil].concat();
        for cut in 1..text.len() {
            let mut net = Net::new(&rules);
            let mut conn = Conn::open(&mut net, (CLIENT, 40000), (SERVER, 80));
            conn.say(&mut net, &text.as_bytes()[..cut]);
            // The request itself is what alerts, not the body before it.
            assert_eq!(net.alerts(), if cut == text.len() { vec![1] } else { vec![] }, "{cut}");
            conn.say(&mut net, &text.as_bytes()[cut..]);
            assert_eq!(net.alerts(), [1], "{before} {cut}");
        }
    }
    // Two hosts in one request: both are looked at, but it is one request.
    let mut net = Net::new(&rules);
    let mut conn = Conn::open(&mut net, (CLIENT, 40000), (SERVER, 80));
    conn.say(&mut net, b"GET /two HTTP/1.1\r\nHost: a.example\r\nHost: evil.example\r\n\r\n");
    assert_eq!(net.alerts(), [2]);
}

#[test]
fn hiding_in_missing_or_late_bytes() {
    let rules = rule(1, "tcp any any -> any any", "content:\"abc\"; content:\"xyz\"; distance:0;");
    // The server speaks while a piece is still on its way.
    let mut net = Net::new(&rules);
    let conn = Conn::open(&mut net, (CLIENT, 40000), (SERVER, 21));
    net.frame(&conn.up(ACK, 5, b"z"));
    net.frame(&conn.down(ACK, 0, b"hello"));
    net.frame(&conn.up(ACK, 0, b"abcxy"));
    assert_eq!(net.alerts(), [1]);
    // A forged reset does not end the inspection.
    let mut net = Net::new(&rules);
    let mut conn = Conn::open(&mut net, (CLIENT, 40000), (SERVER, 21));
    conn.say(&mut net, b"abc");
    net.frame(&conn.up(RST, 0, b""));
    net.frame(&conn.down(RST | ACK, 0, b""));
    conn.say(&mut net, b"xyz");
    assert_eq!(net.alerts(), [1]);
    // Data in the SYN, as with TCP Fast Open. It counts if the server says that
    // it has taken it.
    for taken in [true, false] {
        let mut net = Net::new(&rules);
        let mut conn = Conn::new((CLIENT, 40000), (SERVER, 21));
        net.frame(&conn.up(SYN, 0, b"abc x"));
        conn.client_seq += if taken { 6 } else { 1 };
        net.frame(&conn.down(SYN | ACK, 0, b""));
        conn.server_seq += 1;
        conn.say(&mut net, b"yz");
        net.finish();
        assert_eq!(net.alerts().len(), usize::from(taken));
    }
}

#[test]
fn flow_records_add_up() {
    let mut net = Net::new("");
    let mut conn = Conn::open(&mut net, (CLIENT, 40000), (SERVER, 80));
    conn.say(&mut net, b"GET / HTTP/1.1\r\n\r\n");
    conn.answer(&mut net, &[b'x'; 1000]);
    net.wait(61);
    let flows = net.of_type("flow");
    assert_eq!(flows.len(), 1);
    assert_eq!(flows[0].text("flow.reason"), "active");
    assert_eq!(flows[0].text("flow.state"), "established");
    let id = flows[0].number("flow_id");
    conn.close(&mut net);
    net.wait(20);
    let flows = net.of_type("flow");
    assert_eq!(flows.len(), 2);
    let last = flows[1];
    assert_eq!(last.number("flow_id"), id);
    assert_eq!(last.text("flow.state"), "closed");
    assert_eq!(last.number("flow.pkts_toserver"), 5.0);
    assert_eq!(last.number("flow.pkts_toclient"), 3.0);
    assert_eq!(last.number("flow.bytes_toserver"), 5.0 * 54.0 + 18.0);
    assert_eq!(last.number("flow.bytes_toclient"), 3.0 * 54.0 + 1000.0);
    assert_eq!(last.number("flow.age"), 61.0);
    assert!(!last.flag("flow.alerted"));
    let stats = net.of_type("stats");
    assert_eq!(stats.last().unwrap().number("stats.decoder.pkts"), 5.0);
}

#[test]
fn rules_about_a_connection_match_once() {
    let rules = rule(1, "tcp any any -> any 22", "flow:to_server;")
        + &rule(2, "tcp any any -> any 22", "flow:to_server,established;")
        + &rule(3, "tcp any 22 -> any any", "flow:to_client,established;")
        + &rule(4, "ip $EXTERNAL_NET any <> $HOME_NET any", "")
        + &rule(5, "ip [198.51.100.0/24,!198.51.100.7] any -> any any", "");
    let mut net = Net::new(&rules);
    net.frame(&Conn::new((CLIENT, 40000), (SERVER, 22)).up(SYN, 0, b""));
    assert_eq!(net.alerts(), [1, 4]);
    let mut net = Net::new(&rules);
    let mut conn = Conn::open(&mut net, (CLIENT, 40000), (SERVER, 22));
    assert_eq!(net.alerts(), [1, 4, 4, 2]);
    conn.answer(&mut net, b"SSH-2.0-x");
    conn.say(&mut net, b"SSH-2.0-y");
    conn.close(&mut net);
    net.finish();
    assert_eq!(net.alerts(), [1, 4, 4, 2, 3]);
}

#[test]
fn single_packets() {
    let rules = rule(1, "icmp any any -> any any", "itype:8; dsize:>100;")
        + &rule(2, "udp any any -> any 9", "content:\"|00 01|\"; offset:1; depth:2; dsize:4;")
        + &rule(3, "tcp any any -> any any", "flags:FPU;")
        + &rule(4, "ip any any -> any any", "content:\"gre\";");
    let mut net = Net::new(&rules);
    let (a, b) = (ip(CLIENT), ip(SERVER));
    let echo = |n: usize| [vec![8, 0, 0, 0, 0, 1, 0, 1], vec![0; n]].concat();
    net.frame(&frame(a, b, 1, &echo(56)));
    assert_eq!(net.alerts(), []);
    net.frame(&frame(a, b, 1, &echo(1000)));
    net.udp((CLIENT, 1), (SERVER, 9), &[7, 0, 1, 7]);
    net.udp((CLIENT, 2), (SERVER, 9), &[7, 7, 0, 1]);
    net.frame(&frame(a, b, 6, &tcp((1, 2), 1, 0, 0x29, b"")));
    net.frame(&frame(a, b, 47, b"some gre"));
    assert_eq!(net.alerts(), [1, 2, 3, 4]);
    // The same over IPv6, and inside a VLAN.
    let mut net = Net::new(&rules);
    let six = frame(ip("2001:db8::1"), ip("2001:db8::2"), 17, &udp((1, 9), &[7, 0, 1, 7]));
    net.frame(&six);
    let mut vlan = frame(a, b, 17, &udp((1, 9), &[7, 0, 1, 7]));
    vlan.splice(12..12, [0x81, 0, 0, 5]);
    net.frame(&vlan);
    assert_eq!(net.alerts(), [2, 2]);
    assert_eq!(net.of_type("alert")[0].text("src_ip"), "2001:db8::1");
}

#[test]
fn floods_do_not_become_floods_of_events() {
    let rules = rule(1, "udp any any -> any any", "content:\"noise\";")
        + &rule(2, "udp any any -> any any", "content:\"signal\";");
    let mut net =
        Net::with("alerts_per_second = 20\nevents_per_second = 30\nmax_flows = 100", &rules);
    for i in 0..900u16 {
        net.udp((CLIENT, 1000 + i), (SERVER, 9), b"noise");
    }
    net.udp((CLIENT, 1), (SERVER, 9), b"signal");
    let alerts = net.alerts();
    assert_eq!(alerts, [vec![1; 5], vec![2]].concat());
    net.finish();
    let counts = net.engine.counts();
    assert_eq!(counts.alerts_held_back, 895);
    assert_eq!(counts.evicted, 801);
    assert_eq!(net.of_type("flow").len(), 30);
    assert_eq!(net.engine.counts().records_held_back, 871);
}

#[test]
fn still_looks_at_packets_when_memory_is_short() {
    let rules = rule(1, "tcp any any -> any any", "content:\"evil\";");
    let mut net = Net::with("stream_memcap_mb = 1", &rules);
    let filler = [b'x'; 1400];
    for i in 0..200 {
        let mut conn = Conn::open(&mut net, (CLIENT, 1000 + i), (SERVER, 9));
        for _ in 0..12 {
            conn.say(&mut net, &filler);
        }
    }
    let counts = net.engine.counts();
    assert!(counts.not_reassembled > 0);
    assert!(counts.stream_memory < 1_200_000, "{}", counts.stream_memory);
    let mut conn = Conn::open(&mut net, (CLIENT, 9999), (SERVER, 9));
    conn.say(&mut net, b"some evil here");
    assert_eq!(net.alerts(), [1]);
    net.finish();
}

#[test]
fn long_transfers_take_little_memory() {
    // Records of 16,000 bytes, cut anywhere.
    let mut record = vec![23, 3, 3, 0x3e, 0x80];
    record.resize(5 + 16_000, b'?');
    let web = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n".to_vec();
    for (hello, bytes, most, at_the_end) in [
        (client_hello("a.example"), record.repeat(20), 50_000, 9_000),
        (web, vec![b'?'; 300_000], 50_000, 50_000),
        (b"anything".to_vec(), vec![b'?'; 300_000], 50_000, 50_000),
    ] {
        let mut net = Net::new(&rule(1, "tcp any any -> any any", "content:\"evil\";"));
        let mut conn = Conn::open(&mut net, (CLIENT, 40000), (SERVER, 443));
        conn.say(&mut net, &hello);
        let (mut now, mut peak) = (0, 0);
        for piece in bytes.chunks(1400) {
            conn.answer(&mut net, piece);
            conn.say(&mut net, piece);
            now = net.engine.counts().stream_memory;
            peak = now.max(peak);
        }
        assert!(peak < most && now < at_the_end, "{peak} {now}");
    }
}

/// What is in `config/` works as it is, and every starter rule does its job.
#[test]
fn starter_rules() {
    let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("config");
    let settings = std::fs::read_to_string(folder.join("sensor.conf")).unwrap();
    let start = || {
        let mut config = Config::parse(&settings, &folder).unwrap();
        let rules = config.load_rules().unwrap();
        assert!(rules.skipped.is_empty());
        let engine = Engine::new(&config, rules.rules, 0, 0);
        Net { engine, time: 0, events: Vec::new(), sums: false }
    };
    const OUTSIDE: &str = "203.0.113.7";
    const INSIDE: &str = "192.168.1.5";
    let request = |path: &str, agent: &str| {
        format!("GET {path} HTTP/1.1\r\nHost: a\r\nUser-Agent: {agent}\r\n\r\n")
    };
    // From, to, port, what the one end says and what the other answers.
    let conversations = [
        (OUTSIDE, INSIDE, 80, request("/index.html", "Mozilla/5.0"), "HTTP/1.1 200 OK\r\n\r\n", 0),
        (OUTSIDE, INSIDE, 80, request("/a?f=../..%2fetc/passwd", "x"), "", 1000020),
        (INSIDE, OUTSIDE, 80, request("/etc/passwd", "x"), "", 0),
        (OUTSIDE, INSIDE, 8080, request("/app/.env", "x"), "", 1000021),
        (OUTSIDE, INSIDE, 80, request("/", "() { :;}; id"), "", 1000022),
        (OUTSIDE, INSIDE, 9200, request("/", "${JNDI:ldap://x}"), "", 1000023),
        (INSIDE, OUTSIDE, 4444, "Microsoft Windows [Version 10.0]\r\nC:\\>".into(), "", 1000030),
        (OUTSIDE, INSIDE, 4444, "id\n".into(), "uid=0(root) gid=0(root) groups=0", 1000031),
        (INSIDE, OUTSIDE, 3333, r#"{"method":"mining.subscribe"}"#.into(), "", 1000032),
        (INSIDE, OUTSIDE, 80, request("/a.ps1", "WindowsPowerShell/5.1"), "", 1000033),
        (INSIDE, "10.0.0.3", 80, request("/a.ps1", "WindowsPowerShell/5.1"), "", 0),
        (INSIDE, OUTSIDE, 445, "x".into(), "", 1000040),
        (INSIDE, "10.0.0.3", 445, "x".into(), "", 0),
        (INSIDE, "10.0.0.3", 23, "x".into(), "", 1000041),
    ];
    for (client, server, port, text, answer, sid) in conversations {
        let mut net = start();
        let mut conn = Conn::open(&mut net, (client, 40000), (server, port));
        conn.say(&mut net, text.as_bytes());
        conn.answer(&mut net, answer.as_bytes());
        conn.close(&mut net);
        let expected = if sid == 0 { vec![] } else { vec![sid] };
        assert_eq!(net.alerts(), expected, "{client} {server}:{port} {text}");
    }
    for (name, sid) in [("Sensor-Test.example", 1000001), ("a.b.onion", 1000034)] {
        let mut net = start();
        net.udp((INSIDE, 40000), (OUTSIDE, 53), &dns(name, [1, 0]));
        net.udp((INSIDE, 40000), (OUTSIDE, 53), &dns("onion.example", [1, 0]));
        assert_eq!(net.alerts(), [sid], "{name}");
    }
    for (port, count, sid) in [(22, 20, 1000010), (3389, 20, 1000011), (25, 100, 1000012)] {
        let mut net = start();
        for i in 0..count {
            assert_eq!(net.alerts(), [], "{port} {i}");
            net.frame(&Conn::new((OUTSIDE, 2000 + i), (INSIDE, port)).up(SYN, 0, b""));
        }
        assert_eq!(net.alerts(), [sid]);
    }
    let mut net = start();
    let ping = [&[8, 0, 0, 0, 0, 1, 0, 1][..], &[7; 900]].concat();
    for _ in 0..25 {
        net.frame(&frame(ip(INSIDE), ip(OUTSIDE), 1, &ping));
    }
    assert_eq!(net.alerts(), [1000035]);
}
