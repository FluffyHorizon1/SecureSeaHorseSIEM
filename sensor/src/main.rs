use seahorse_sensor::config::Config;
use seahorse_sensor::decode::{link_supported, Frame};
use seahorse_sensor::engine::Engine;
use seahorse_sensor::output::Output;
use seahorse_sensor::pcap::PcapReader;
use seahorse_sensor::rules::RuleSet;
use std::fs::File;
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicU32, Ordering};

const HELP: &str = "\
Watches a network interface and writes alerts and flow records.

Usage: seahorse-sensor [--config FILE] [--check | --read FILE]

  --config FILE  settings (default: /etc/seahorse-sensor/sensor.conf)
  --check        test the settings and the rules, then stop
  --read FILE    read a pcap file instead of the network and write the events
                 to standard output
  --version
  --help";

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("seahorse-sensor: {message}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let mut path = PathBuf::from("/etc/seahorse-sensor/sensor.conf");
    let mut capture: Option<PathBuf> = None;
    let mut only_check = false;
    let mut args = std::env::args_os().skip(1);
    while let Some(arg) = args.next() {
        let mut file = || args.next().ok_or(format!("{} needs a file", arg.to_string_lossy()));
        match arg.to_str() {
            Some("--config") => path = file()?.into(),
            Some("--read") => capture = Some(file()?.into()),
            Some("--check") => only_check = true,
            Some("--version") => {
                println!("seahorse-sensor {}", include_str!("../../VERSION").trim());
                return Ok(());
            }
            Some("--help" | "-h") => {
                println!("{HELP}");
                return Ok(());
            }
            _ => return Err(format!("unknown option {}\n\n{HELP}", arg.to_string_lossy())),
        }
    }
    let text = std::fs::read_to_string(&path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let folder = path.parent().unwrap_or(Path::new("."));
    let mut config =
        Config::parse(&text, folder).map_err(|e| format!("{}: {e}", path.display()))?;
    let rules = config.load_rules()?;
    report(&rules, if only_check { usize::MAX } else { 10 });
    if only_check {
        return Ok(());
    }
    limit_failure_messages();
    match capture {
        Some(file) => read_capture(config, rules, &file),
        None => live(config, rules),
    }
}

fn report(rules: &RuleSet, at_most: usize) {
    eprintln!("{} rules loaded, {} left out", rules.rules.len(), rules.skipped.len());
    for skipped in rules.skipped.iter().take(at_most) {
        eprintln!("  {}: {}", skipped.place, skipped.reason);
    }
    if rules.skipped.len() > at_most {
        eprintln!("  ... run with --check to see all of them");
    }
}

/// A packet that makes the program fail is skipped and counted. Whoever sends
/// many of them should not fill up the system log as well.
fn limit_failure_messages() {
    static PRINTED: AtomicU32 = AtomicU32::new(0);
    std::panic::set_hook(Box::new(|failure| {
        if PRINTED.fetch_add(1, Ordering::Relaxed) < 10 {
            match failure.location() {
                Some(at) => eprintln!("seahorse-sensor: internal error at {at}"),
                None => eprintln!("seahorse-sensor: internal error"),
            }
        }
    }));
}

fn start(config: &Config, rules: RuleSet, now: i64, clock: i64) -> Engine {
    let skipped = rules.skipped.len();
    let mut engine = Engine::new(config, rules.rules, now, clock);
    engine.counts().rules_skipped = skipped as u64;
    engine
}

fn read_capture(mut config: Config, rules: RuleSet, path: &Path) -> Result<(), String> {
    let failed = |e: std::io::Error| format!("{}: {e}", path.display());
    let mut reader =
        PcapReader::new(BufReader::new(File::open(path).map_err(failed)?)).map_err(failed)?;
    let link_type = reader.link_type;
    if !link_supported(link_type) {
        return Err(format!("{}: link type {link_type} is not supported", path.display()));
    }
    config.interface.clear();
    let mut output = Output::open(PathBuf::new(), 0, 0).map_err(failed)?;
    let mut engine = None;
    // Used only if there is not a single packet.
    let mut rules = Some(rules);
    loop {
        let record = reader.next_record();
        let Ok(Some(record)) = record else {
            // Report what came before the damage, then the damage.
            let mut engine =
                engine.unwrap_or_else(|| start(&config, rules.take().unwrap_or_default(), 0, 0));
            engine.finish();
            output.write(&engine.take_output()).map_err(|e| e.to_string())?;
            return record.map(|_| ()).map_err(failed);
        };
        let engine = engine.get_or_insert_with(|| {
            start(&config, rules.take().unwrap_or_default(), record.time, 0)
        });
        let (wire_len, data) = (record.wire_len, record.data);
        engine.packet(record.time, 0, &Frame { link_type, wire_len, check_sums: true, data });
        output.write(&engine.take_output()).map_err(|e| e.to_string())?;
    }
}

#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
fn live(config: Config, rules: RuleSet) -> Result<(), String> {
    use seahorse_sensor::linux::{self, Socket};
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    if config.interface.is_empty() {
        return Err("`interface` is not set".into());
    }
    if linux::is_root() {
        eprintln!("running as root is not needed; see packaging/seahorse-sensor.service");
    }
    let mut output =
        Output::open(config.eve_file.clone(), config.eve_max_bytes, config.eve_max_files)
            .map_err(|e| format!("cannot write {}: {e}", config.eve_file.display()))?;
    let interface = &config.interface;
    let socket = Socket::open(interface).map_err(|e| match e.kind() {
        std::io::ErrorKind::PermissionDenied => {
            format!("cannot listen on {interface}: this needs the CAP_NET_RAW capability")
        }
        _ => format!("cannot listen on {interface}: {e}"),
    })?;
    linux::drop_privileges().map_err(|e| format!("cannot give up privileges: {e}"))?;
    linux::catch_signals();

    // The engine's time never goes back, even if somebody sets the clock.
    let begin = Instant::now();
    let times = || {
        let now = begin.elapsed().as_micros() as i64;
        let day = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
        (now, day.as_micros() as i64 - now)
    };
    let (now, clock) = times();
    let mut engine = start(&config, rules, now, clock);
    eprintln!("listening on {interface}");
    let mut buffer = vec![0u8; 256 * 1024];
    let mut last_write = Instant::now();
    let result = loop {
        if linux::stopping() {
            break Ok(());
        }
        let received = match socket.receive(&mut buffer) {
            Ok(received) => received,
            // For example when the interface goes away. The service is
            // started again and waits for it to come back.
            Err(e) => break Err(format!("stopped listening on {interface}: {e}")),
        };
        let (now, clock) = times();
        match received {
            Some(packet) => {
                let frame = Frame {
                    link_type: packet.link_type,
                    wire_len: packet.wire_len,
                    check_sums: packet.check_sums,
                    data: buffer.get(..packet.length).unwrap_or_default(),
                };
                engine.packet(now, clock, &frame);
            }
            None => engine.tick(now, clock),
        }
        if last_write.elapsed() > Duration::from_millis(200) || engine.output_size() > 1 << 16 {
            last_write = Instant::now();
            count(&socket, &mut engine);
            engine.counts().write_errors = output.errors;
            write(&mut output, &engine.take_output());
        }
    };
    count(&socket, &mut engine);
    engine.finish();
    write(&mut output, &engine.take_output());
    return result;

    fn count(socket: &Socket, engine: &mut Engine) {
        if let Ok((packets, drops)) = socket.statistics() {
            engine.counts().kernel_packets += packets;
            engine.counts().kernel_drops += drops;
        }
    }

    fn write(output: &mut Output, lines: &str) {
        let first = output.errors == 0;
        if let (Err(e), true) = (output.write(lines), first) {
            eprintln!("cannot write events: {e}");
        }
    }
}

#[cfg(not(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64"))))]
fn live(_: Config, _: RuleSet) -> Result<(), String> {
    Err("listening on an interface needs Linux on x86-64 or arm64; --read works everywhere".into())
}
