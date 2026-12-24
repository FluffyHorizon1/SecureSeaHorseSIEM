# Threat intelligence feeds

Put feed files here (the directory named by `feeds_dir` in `server.conf`).
Every `.csv` file in it is loaded at startup and loaded again when a file
changes (`feeds_reload_interval_s`). JSON feeds are not read.

## Format

One indicator per line, pipe-delimited:

```
# type | value               | severity | description        | mitre_id  | tags
ip     | 203.0.113.50        | critical | Known C2 server    | T1071.001 | c2
cidr   | 198.51.100.0/24     | high     | Abuse-heavy block  | T1583.003 | hosting
domain | evil-update.example | critical | C2 domain          | T1071.001 | c2
```

- `type` and `value` are required; `severity` defaults to `high`.
- `severity` is `low`, `medium`, `high` or `critical`, in upper or lower case.
  Anything else is loaded as `high`, with a warning in the server log that
  names the line (the first 10 per file, then a count).
- A line whose first non-blank character is `#` is a comment. A `#`
  anywhere else is part of the field (a URL fragment, a description), so a
  line cannot end with a trailing comment.
- Values are compared case-insensitively.

## Types

Indicators are compared with the agent's IPv4 address and with what is
extracted from the log text of each agent report (a 512-byte preview of
the newest collected log line).

| `type` (aliases) | Value | Matches |
|---|---|---|
| `ip` (`ipv4`, `ip_address`) | IPv4 address `a.b.c.d` | the agent address and IPv4 addresses in the log text |
| `cidr` | IPv4 range `a.b.c.d/0-32`; a bare address is a /32 | the same addresses |
| `domain` (`fqdn`, `hostname`) | domain name | host names in the log text; `evil.example` also matches `a.evil.example`, not `notevil.example` |
| `hash` (`md5`, `sha1`, `sha256`, `file_hash`) | hex digest | MD5, SHA-1 and SHA-256 hex strings in the log text (other lengths never match) |
| `url` | full `http://` or `https://` URL | the same URL in the log text, exactly |
| `email` | address | email addresses in the log text |

## Lines that are skipped

These lines are not loaded. Each one is reported as a warning in the server
log with the file name and line number (the first 10 per file, then a
count), at startup and on every reload:

- an unknown type, for example a header row or a typo such as `domian`;
- an `ip` or `cidr` value that is not IPv4. IPv6 indicators (`ipv6` or
  an IPv6 value) are not matched: agents report IPv4 addresses and log text
  is searched for IPv4 only;
- `useragent` (`user_agent`, `ua`) entries. User agents are not matched:
  the text checked against feeds is an auth-log or syslog line or a Windows
  logon event, and the agents collect no web or proxy logs, which is where
  user agents appear;
- any other value that contains a space or tab (usually a trailing
  `# note`);
- a line with no value, or longer than 8192 bytes.
