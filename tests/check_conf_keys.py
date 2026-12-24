#!/usr/bin/env python3
"""Audit shipped conf files for keys the C++ code never reads.

A key is "unread" if no conf.get / get_bool / get_int / get_int_clamped /
get_size / get_double call in server/src or client/src names it.

Unread keys that default to true over-claim a feature. This script fails
when that happens, with one documented exception: hunt_enabled (POST
/api/hunt is live; the key itself is not read and cannot turn hunt off).

The user manual is held to the same list: a key in one of its ```ini blocks,
or in a table headed Key | Default | Description, must be one the code reads.
An operator who copies an unread key gets no error and no effect.

allow_protocol_v1 must be present in the shipped server.conf, set false,
and read by conf.get*. A true shipped value would accept CRC-only v1 on
every fresh install; an unread key would ignore the operator.

Usage (from the repo root or any cwd):
    python3 tests/check_conf_keys.py
    python3 tests/check_conf_keys.py --root /path/to/SecureSeaHorseSIEM
"""
from __future__ import annotations

import argparse, re, sys
from pathlib import Path

# Feature is live; the tuning key is not read. Do not treat true as an overclaim.
# hunt_enabled: /api/hunt is live; the key itself is not read.
# soar_verify_tls: safe default (verify on) for an unwired SOAR client;
#   soar_enabled is already false, so this does not advertise SOAR as on.
ALLOW_UNREAD_TRUE = {"hunt_enabled", "soar_verify_tls"}

GET_RX = re.compile(
    r'conf\.get(?:_bool|_int|_int_clamped|_size|_double)?\(\s*"([^"]+)"'
)
KEY_RX = re.compile(r"^([A-Za-z0-9_.-]+)\s*=\s*(.*?)\s*$")


def conf_assignments(path: Path):
    rows = []
    for i, line in enumerate(path.read_text(errors="replace").splitlines(), 1):
        s = line.split("#", 1)[0].strip()
        if not s:
            continue
        m = KEY_RX.match(s)
        if m:
            rows.append((m.group(1), m.group(2).strip(), i))
    return rows


def is_true(val: str) -> bool:
    return val.lower() in {"true", "yes", "on", "1"}


def is_false(val: str) -> bool:
    return val.lower() in {"false", "no", "off", "0"}


# Must be shipped false AND read. Unread would ignore an operator who turns
# the hatch on; true would enable the downgrade on every fresh install.
REQUIRED_READ_FALSE = {
    "server/config/server.conf": {"allow_protocol_v1"},
}


def code_get_keys(root: Path) -> set[str]:
    keys = set()
    for folder in (root / "server" / "src", root / "client" / "src"):
        if not folder.exists():
            continue
        for p in folder.rglob("*"):
            if p.suffix in {".cpp", ".h", ".hpp"}:
                text = p.read_text(errors="replace")
                keys.update(GET_RX.findall(text))
    return keys


MANUAL = Path("docs") / "USER_MANUAL.md"


def manual_keys(path: Path):
    """(key, line) for every configuration key the manual tells people to set."""
    rows = []
    fence = None      # info string of the code block we are in
    in_table = False
    for i, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        s = line.strip()
        if s.startswith("```"):
            fence = s[3:].strip() if fence is None else None
            continue
        if fence is not None:
            m = KEY_RX.match(s.split("#", 1)[0].strip()) if fence == "ini" else None
            if m:
                rows.append((m.group(1), i))
            continue
        if not s.startswith("|"):
            in_table = False
            continue
        cells = [c.strip() for c in s.strip("|").split("|")]
        if cells == ["Key", "Default", "Description"]:
            in_table = True
        elif in_table:
            m = re.match(r"`([A-Za-z0-9_.-]+)`$", cells[0])
            if m:
                rows.append((m.group(1), i))
    return rows


def windows_installer_problems(root: Path, script: str) -> list[str]:
    """Mistakes that show only on Windows. No CI job compiles the script."""
    problems = []
    for name in re.findall(r'MUI_PAGE_LICENSE\s+"([^"]+)"', script):
        if not (root / name).is_file():
            problems.append(f"names a licence file that does not exist: {name}")
    # $INSTDIR contains a space. Unquoted, the program gets `--config C:\Program`.
    for command in re.findall(r"binPath= (.*?) start=", script):
        if command.count("$INSTDIR") != command.count('\\"$INSTDIR'):
            problems.append(f"does not quote a path in binPath: {command}")
    # An existing configuration file may be replaced only under another name.
    overwrite = True
    for line in script.splitlines():
        words = line.split()
        if words[:1] == ["SetOverwrite"]:
            overwrite = words[1] != "off"
        elif words[:1] == ["File"] and line.rstrip().endswith('.conf"'):
            if overwrite and not re.search(r"/oname=\S+\.new\b", line):
                problems.append(f"overwrites an existing file: {line.strip()}")
    return problems


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", type=Path, default=None)
    args = ap.parse_args()
    root = (args.root or Path(__file__).resolve().parents[1]).resolve()

    shipped = [
        root / "server" / "config" / "server.conf",
        root / "client" / "config" / "client.conf",
    ]
    for p in shipped:
        if not p.is_file():
            print(f"MISSING {p}", file=sys.stderr)
            return 2

    got = code_get_keys(root)
    unread = []
    overclaim = []
    for path in shipped:
        rel = path.relative_to(root)
        for key, val, line in conf_assignments(path):
            if key in got:
                continue
            unread.append((str(rel), line, key, val))
            if is_true(val) and key not in ALLOW_UNREAD_TRUE:
                overclaim.append((str(rel), line, key, val))

    print(f"Shipped conf audit ({root})")
    print(f"  conf.get* keys in server/src + client/src: {len(got)}")
    print(f"  unread shipped keys: {len(unread)}")
    for rel, line, key, val in unread:
        flag = "OVERCLAIM" if (rel, line, key, val) in overclaim else (
            "ok-true (allow-listed)" if key in ALLOW_UNREAD_TRUE and is_true(val) else "unread"
        )
        print(f"    [{flag}] {rel}:{line}  {key} = {val}")

    quoted = manual_keys(root / MANUAL)
    print(f"  keys quoted in {MANUAL.as_posix()}: {len(quoted)}")
    unknown = [(key, line) for key, line in quoted if key not in got]
    if len(quoted) < 50:
        print(f"\nFAIL: found only {len(quoted)} keys in the manual; its tables or blocks changed shape")
        return 1
    if unknown:
        print("\nFAIL: the manual names configuration keys the code never reads:")
        for key, line in unknown:
            print(f"  {MANUAL.as_posix()}:{line}  {key}")
        return 1

    policy_fail = []
    for rel_s, keys in REQUIRED_READ_FALSE.items():
        path = root / rel_s
        assigned = {k: (v, line) for k, v, line in conf_assignments(path)}
        for key in sorted(keys):
            if key not in got:
                policy_fail.append(f"{rel_s}: {key} is not read by conf.get*")
            if key not in assigned:
                policy_fail.append(f"{rel_s}: {key} is missing from the shipped file")
                continue
            val, line = assigned[key]
            if not is_false(val):
                policy_fail.append(f"{rel_s}:{line}  {key} = {val} (must be false)")
            else:
                state = "read" if key in got else "NOT read"
                print(f"  policy: {rel_s}:{line}  {key} = {val} ({state}, must stay false)")

    if overclaim or policy_fail:
        if overclaim:
            print("\nFAIL: unread keys default to true (would over-claim a feature):")
            for rel, line, key, val in overclaim:
                print(f"  {rel}:{line}  {key} = {val}")
        if policy_fail:
            print("\nFAIL: required fail-closed key is missing, unread, or not false:")
            for row in policy_fail:
                print(f"  {row}")
        return 1

    # Shipped server.conf is enforce. The code default when the key is absent
    # is the same value. warn and off are explicit opt-outs and must not be
    # the value a fresh install copies in.
    server_conf = root / "server" / "config" / "server.conf"
    bind = {k: v for k, v, _ in conf_assignments(server_conf)}.get("mtls_device_bind")
    if bind != "enforce":
        print(f"\nFAIL: server/config/server.conf mtls_device_bind must be enforce "
              f"(shipped default), got {bind!r}")
        return 1

    # The Linux installer and the Windows package copy this file. They do not
    # write their own mtls_device_bind assignment. The Linux unit allows
    # writes only under logs/ and data/.
    linux_installer = (root / "installer" / "install_linux.sh").read_text(errors="replace")
    windows_installer = (root / "installer" / "installer_windows.nsi").read_text(errors="replace")
    assign_rx = re.compile(r"(?m)^[ \t]*mtls_device_bind[ \t]*=")
    if "server/config/server.conf" not in linux_installer:
        print("\nFAIL: install_linux.sh must copy server/config/server.conf")
        return 1
    if assign_rx.search(linux_installer):
        print("\nFAIL: install_linux.sh must not assign mtls_device_bind")
        return 1
    if "ReadWritePaths=$PREFIX/server/logs $PREFIX/server/data" not in linux_installer:
        print("\nFAIL: install_linux.sh unit must allow writes only under logs/ and data/")
        return 1
    if "server\\config\\server.conf" not in windows_installer:
        print("\nFAIL: installer_windows.nsi must package server\\config\\server.conf")
        return 1
    if assign_rx.search(windows_installer):
        print("\nFAIL: installer_windows.nsi must not assign mtls_device_bind")
        return 1

    for problem in windows_installer_problems(root, windows_installer):
        print(f"\nFAIL: installer_windows.nsi {problem}")
        return 1

    print("\nOK: no unread shipped key defaults to true (except documented hunt_enabled).")
    print("OK: shipped mtls_device_bind = enforce")
    print("OK: installers copy that server.conf and do not override the key")
    print("OK: allow_protocol_v1 is read and shipped false.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
