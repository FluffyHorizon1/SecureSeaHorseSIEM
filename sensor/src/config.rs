//! The configuration file: `key = value` lines, `#` starts a comment.

use crate::rules::{parse_addresses, parse_ports, Names, RuleSet};
use std::path::{Path, PathBuf};

pub struct Config {
    /// Goes into every event as `host`.
    pub sensor_name: String,
    pub interface: String,
    pub rule_files: Vec<PathBuf>,
    pub classification_file: Option<PathBuf>,
    /// Empty for standard output.
    pub eve_file: PathBuf,
    pub eve_max_bytes: u64,
    /// Old files to keep.
    pub eve_max_files: u32,
    pub flow_update_s: u32,
    pub stats_interval_s: u32,
    pub max_flows: usize,
    pub stream_memcap_mb: usize,
    pub alerts_per_second: u32,
    pub events_per_second: u32,
    pub names: Names,
}

impl Default for Config {
    fn default() -> Self {
        let mut names = Names::default();
        let home = "[10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,169.254.0.0/16,fc00::/7,fe80::/10]";
        for (name, value) in [("HOME_NET", home), ("EXTERNAL_NET", "!$HOME_NET")] {
            names.addresses.insert(name.into(), value.into());
        }
        Config {
            sensor_name: String::new(),
            interface: String::new(),
            rule_files: Vec::new(),
            classification_file: None,
            eve_file: PathBuf::new(),
            eve_max_bytes: 64 * 1024 * 1024,
            eve_max_files: 5,
            flow_update_s: 60,
            stats_interval_s: 60,
            max_flows: 65_536,
            stream_memcap_mb: 128,
            alerts_per_second: 100,
            events_per_second: 500,
            names,
        }
    }
}

impl Config {
    /// Reads a configuration. Relative paths in it start at `folder`.
    pub fn parse(text: &str, folder: &Path) -> Result<Config, String> {
        let mut config = Config::default();
        for (i, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let result = match line.split_once('=') {
                Some((key, value)) => config.set(key.trim(), value.trim(), folder),
                None => Err("expected `key = value`".into()),
            };
            result.map_err(|e| format!("line {}: {e}", i + 1))?;
        }
        // A mistake here would silently switch off every rule that uses it.
        for name in config.names.addresses.keys() {
            let set = parse_addresses(&format!("${name}"), &config.names);
            set.map_err(|e| format!("the address list {name}: {e}"))?;
        }
        for name in config.names.ports.keys() {
            let set = parse_ports(&format!("${name}"), &config.names);
            set.map_err(|e| format!("the port list {name}: {e}"))?;
        }
        Ok(config)
    }

    fn set(&mut self, key: &str, value: &str, folder: &Path) -> Result<(), String> {
        fn within<T>(value: &str, low: T, high: T) -> Result<T, String>
        where
            T: std::str::FromStr + PartialOrd + std::fmt::Display,
        {
            match value.parse::<T>() {
                Ok(n) if low <= n && n <= high => Ok(n),
                _ => Err(format!("`{value}` is not a number from {low} to {high}")),
            }
        }
        match key {
            "sensor_name" => self.sensor_name = value.into(),
            "interface" => self.interface = value.into(),
            "home_net" => {
                self.names.addresses.insert("HOME_NET".into(), value.into());
            }
            "rule_files" => {
                let files = value.split(',').map(str::trim).filter(|f| !f.is_empty());
                self.rule_files = files.map(|f| folder.join(f)).collect();
            }
            "classification_file" => {
                self.classification_file = (!value.is_empty()).then(|| folder.join(value));
            }
            "eve_file" if value == "-" => self.eve_file = PathBuf::new(),
            "eve_file" => self.eve_file = folder.join(value),
            "eve_max_bytes" => self.eve_max_bytes = within(value, 64 * 1024, 1 << 40)?,
            "eve_max_files" => self.eve_max_files = within(value, 1, 100)?,
            "flow_update_s" => self.flow_update_s = within(value, 0, 86_400)?,
            "stats_interval_s" => self.stats_interval_s = within(value, 1, 86_400)?,
            "max_flows" => self.max_flows = within(value, 16, 10_000_000)?,
            "stream_memcap_mb" => self.stream_memcap_mb = within(value, 1, 65_536)?,
            "alerts_per_second" => self.alerts_per_second = within(value, 1, 100_000)?,
            "events_per_second" => self.events_per_second = within(value, 1, 100_000)?,
            _ => match key.split_once('.') {
                Some(("var", name)) if !name.is_empty() => {
                    self.names.addresses.insert(name.into(), value.into());
                }
                Some(("port", name)) if !name.is_empty() => {
                    self.names.ports.insert(name.into(), value.into());
                }
                _ => return Err(format!("unknown key `{key}`")),
            },
        }
        Ok(())
    }

    /// Reads the files with rules. A file that cannot be read is an error; a
    /// rule that cannot be used is only left out.
    pub fn load_rules(&mut self) -> Result<RuleSet, String> {
        let read = |path: &Path| {
            std::fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))
        };
        if let Some(path) = &self.classification_file {
            let text = read(path)?;
            self.names.add_classes(&String::from_utf8_lossy(&text));
        }
        let mut rules = RuleSet::default();
        for path in &self.rule_files {
            let name = path.file_name().unwrap_or(path.as_os_str());
            rules.add(&name.to_string_lossy(), &read(path)?, &self.names);
        }
        Ok(rules)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Result<Config, String> {
        Config::parse(text, Path::new("/etc/sensor"))
    }

    #[test]
    fn reads_the_keys() {
        let text = "# comment\n\ninterface = eth0\nhome_net = [192.0.2.0/24]\n\
                    rule_files = a.rules, /b.rules\neve_file = -\nmax_flows = 100\n\
                    var.DNS_SERVERS = $HOME_NET\nport.HTTP_PORTS = [80,8080]\n";
        let config = parse(text).unwrap();
        assert_eq!(config.interface, "eth0");
        assert_eq!(config.rule_files, [Path::new("/etc/sensor/a.rules"), Path::new("/b.rules")]);
        assert_eq!(config.eve_file, Path::new(""));
        assert_eq!(config.max_flows, 100);
        assert_eq!(config.names.addresses.get("DNS_SERVERS").unwrap(), "$HOME_NET");
        assert_eq!(config.names.ports.get("HTTP_PORTS").unwrap(), "[80,8080]");
    }

    #[test]
    fn refuses_what_it_does_not_understand() {
        for (text, wanted) in [
            ("interfaec = eth0", "line 1: unknown key"),
            ("\nmax_flows = many", "line 2: `many` is not a number"),
            ("max_flows = 1", "is not a number from 16"),
            ("interface eth0", "expected `key = value`"),
            ("home_net = 192.0.2.0/33", "the address list"),
            ("home_net = $HOME_NET", "nested too deeply"),
            ("var.X = $Y", "$Y is not set"),
            ("port.WEB = 80,99999", "the port list WEB: `99999` is not a port"),
            ("port.WEB = $HOME_NET", "the port list"),
        ] {
            let error = parse(text).err().unwrap();
            assert!(error.contains(wanted), "{text}: {error}");
        }
    }
}
