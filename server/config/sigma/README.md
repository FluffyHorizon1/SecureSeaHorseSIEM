# Sigma rules

Sigma YAML rules (`*.yml`, `*.yaml`) in this folder are loaded once, when the
server starts, if `sigma_enabled = true` (default `false`) and
`sigma_rules_dir` points here. There is no reload: restart the server after a
change. `sigma_auto_reload` and `sigma_reload_s` are not read.

## What the rules are matched against

Only the raw log line an agent sends (a 512-byte preview of the last record).
The server supplies no other fields, so a rule that needs `Image`,
`CommandLine`, `User` or any other field cannot match. Most community rules
do. Keyword lists, and field selections on `_raw` or `message`, work.
`logsource` is not used to filter.

At start-up the server log names each loaded rule that uses another field and
says what that means: the rule can never match, it can match only in part, or
(`selection and not filter`, where `filter` needs such a field) its exclusion
is never applied and it fires more often than it should. The last line gives
the number of rules that can match.

## Supported subset

- Keyword lists: a list of strings, any of which may appear in the line
- `_raw` or `message`, plain or with one of `|contains`, `|startswith`,
  `|endswith`, `|re`. `|re` is case-sensitive, everything else is not
- `condition` with `and`, `or`, `not`, parentheses, `1 of` / `all of` with a
  name, `prefix*` or `them`

A rule is skipped, with a warning in the server log that names it, when it
uses something else. The common cases:

- A wildcard: an unescaped `*` or `?` in a value. Use `|contains`,
  `|startswith`, `|endswith` or `|re` instead. For a plain asterisk or
  question mark write `\*` or `\?` (inside double quotes: `\\*`, `\\?`)
- An inline list such as `['a', 'b']`. Write one item per line. Quote a value
  that really starts with a bracket: `'[sudo] password'`
- Other modifiers (`|cidr`, `|all`, `|base64offset`, ...), `count` / `near`
  aggregations, and block scalars (`|`, `>`)

Put each rule in its own file. Of several rules in one file, separated by
`---`, only one is loaded; the server log warns about the file.

## Keys

| Key | Required | Notes |
|---|---|---|
| `title` | recommended | Shown in the alert, and names the rule in warnings |
| `id` | recommended | Stored as the rule name of the event; the file name is used if absent |
| `level` | recommended | `informational`, `low`, `medium`, `high` or `critical`, in upper or lower case. `medium` if absent; anything else is also `medium`, with a warning |
| `detection` | yes | One or more named selections |
| `detection.condition` | no | Default: the first selection |

`tags`, `description`, `status` and `falsepositives` are ignored.

## Example

```yaml
title: Suspicious PowerShell Encoded Command
id: 6c5d7c7b-5a8f-4a37-9dfa-5c9d45e8b6b7
level: high
logsource:
  product: windows
detection:
  selection:
    - "powershell.exe -enc"
    - "powershell -EncodedCommand"
  condition: selection
```

## Limits

- 10,000 rules across the directory
- 64 KB per file
- 4 KB per pattern
