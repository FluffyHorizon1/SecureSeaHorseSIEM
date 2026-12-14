#!/usr/bin/env python3
"""Print OpenSSL and libpq versions and compare them to the build floors.

The floors are the set() lines in cmake/siem_dependency_versions.cmake.
This script is what CI runs so the log shows the version that was found and
fails with the library name, that version, and the floor when it is older.

A version below the floor is outside the set this tree builds and tests
against. The comparison is numeric (1.1.1w is 1.1.1, which is below 3.0.0).
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FLOOR_FILE = ROOT / "cmake" / "siem_dependency_versions.cmake"
FLOOR_LINE = re.compile(
    r'^\s*set\((SIEM_OPENSSL_MIN_VERSION|SIEM_LIBPQ_MIN_VERSION)\s+"([^"]+)"\)\s*$',
    re.MULTILINE,
)
NUMERIC = re.compile(r"^(\d+(?:\.\d+)*)")


def parse_version(text: str) -> tuple[int, ...]:
    match = NUMERIC.match(text.strip())
    if not match:
        raise ValueError(f"not a numeric version: {text!r}")
    return tuple(int(part) for part in match.group(1).split("."))


def is_older(found: str, floor: str) -> bool:
    found_parts = parse_version(found)
    floor_parts = parse_version(floor)
    width = max(len(found_parts), len(floor_parts))
    found_parts = found_parts + (0,) * (width - len(found_parts))
    floor_parts = floor_parts + (0,) * (width - len(floor_parts))
    return found_parts < floor_parts


def load_floors() -> dict[str, str]:
    text = FLOOR_FILE.read_text(encoding="utf-8")
    found: dict[str, str] = {}
    for name, value in FLOOR_LINE.findall(text):
        if name in found:
            raise SystemExit(
                f"ERROR: {name} is set more than once in {FLOOR_FILE}. "
                "Keep a single set() line so CI and CMake share one floor."
            )
        parse_version(value)
        found[name] = value
    missing = [
        name
        for name in ("SIEM_OPENSSL_MIN_VERSION", "SIEM_LIBPQ_MIN_VERSION")
        if name not in found
    ]
    if missing:
        raise SystemExit(
            "ERROR: could not read "
            + ", ".join(missing)
            + f" from {FLOOR_FILE}. Expected set(NAME \"x.y.z\") on its own line."
        )
    return found


def run_capture(argv: list[str]) -> str | None:
    try:
        completed = subprocess.run(
            argv,
            check=False,
            capture_output=True,
            text=True,
        )
    except FileNotFoundError:
        return None
    if completed.returncode != 0:
        return None
    return completed.stdout.strip()


def first_version(text: str | None, pattern: str) -> str | None:
    if not text:
        return None
    match = re.search(pattern, text)
    if not match:
        return None
    return match.group(1)


def versions_differ(left: str, right: str) -> bool:
    return is_older(left, right) or is_older(right, left)


def pg_version_num_to_string(num: int) -> str:
    """Format PG_VERSION_NUM the same way CMake's FindPostgreSQL does."""
    if num < 100000:
        major, rem = divmod(num, 10000)
        minor, patch = divmod(rem, 100)
        return f"{major}.{minor}.{patch}"
    major, minor = divmod(num, 10000)
    return f"{major}.{minor}"


def version_from_pg_config_header(path: Path) -> str | None:
    text = path.read_text(encoding="utf-8", errors="replace")
    match = re.search(r"^\s*#\s*define\s+PG_VERSION_NUM\s+(\d+)", text, re.MULTILINE)
    if not match:
        return None
    return pg_version_num_to_string(int(match.group(1)))


def libpq_header() -> tuple[str | None, Path | None]:
    """pg_config.h next to the libpq pkg-config module.

    That header is what CMake reads. A pg_config binary earlier on PATH can
    belong to a different PostgreSQL client and is not this library.
    """
    include_dirs: list[Path] = []
    includedir = run_capture(["pkg-config", "--variable=includedir", "libpq"])
    if includedir:
        include_dirs.append(Path(includedir))
    cflags = run_capture(["pkg-config", "--cflags-only-I", "libpq"]) or ""
    for raw in re.findall(r"-I(\S+)", cflags):
        include_dirs.append(Path(raw))
    seen: set[Path] = set()
    found: list[tuple[str, Path]] = []
    for directory in include_dirs:
        for candidate in (directory / "pg_config.h", directory / "postgresql" / "pg_config.h"):
            if candidate in seen or not candidate.is_file():
                continue
            seen.add(candidate)
            version = version_from_pg_config_header(candidate)
            if version:
                found.append((version, candidate))
    if not found:
        return None, None
    first = found[0][0]
    for version, path in found[1:]:
        if versions_differ(first, version):
            raise SystemExit(
                "ERROR: libpq headers disagree. "
                f"{found[0][1]} is {first}, {path} is {version}. "
                "Refusing to compare a floor against two different libpq headers."
            )
    return found[0]


def check_one(label: str, found: str, floor: str, detail: str) -> bool:
    print(f"{label} found: {found}", flush=True)
    print(f"{label} floor: {floor}", flush=True)
    if detail:
        print(f"{label} detail: {detail}", flush=True)
    if is_older(found, floor):
        print(
            f"ERROR: {label} {found} is older than the minimum supported version {floor}.",
            file=sys.stderr,
        )
        print(
            f"Install {label} {floor} or newer. "
            "CMake applies the same floor when the project configures.",
            file=sys.stderr,
        )
        return False
    print(f"{label} {found} meets minimum {floor}", flush=True)
    return True


def self_test() -> None:
    cases = [
        ("3.0.0", "3.0.0", False),
        ("3.0.13", "3.0.0", False),
        ("1.1.1w", "3.0.0", True),
        ("1.1.1", "3.0.0", True),
        ("14.0", "14.0.0", False),
        ("14.0.0", "14.0.0", False),
        ("13.22", "14.0.0", True),
        ("16.16", "14.0.0", False),
        ("14.10", "14.9", False),
        ("18.4", "14.0.0", False),
        ("19.0", "14.0.0", False),
    ]
    encoded = [
        (160016, "16.16"),
        (190000, "19.0"),
        (140000, "14.0"),
        (90600, "9.6.0"),
    ]
    for num, text in encoded:
        got = pg_version_num_to_string(num)
        if got != text:
            raise SystemExit(
                f"ERROR: PG_VERSION_NUM {num} formatted as {got}, expected {text}"
            )
    for found, floor, older in cases:
        got = is_older(found, floor)
        if got != older:
            raise SystemExit(
                f"ERROR: version compare self-test failed for {found} vs {floor}: "
                f"expected older={older}, got {got}"
            )
    try:
        parse_version("not-a-version")
    except ValueError:
        pass
    else:
        raise SystemExit("ERROR: version compare self-test accepted a non-numeric version")
    print("version compare self-test: ok")


def main() -> int:
    self_test()
    floors = load_floors()
    openssl_floor = floors["SIEM_OPENSSL_MIN_VERSION"]
    libpq_floor = floors["SIEM_LIBPQ_MIN_VERSION"]
    print(f"floors loaded from {FLOOR_FILE}")

    openssl_pc = run_capture(["pkg-config", "--modversion", "openssl"])
    libpq_pc = run_capture(["pkg-config", "--modversion", "libpq"])
    openssl_cli = run_capture(["openssl", "version"])
    pg_config = run_capture(["pg_config", "--version"])
    openssl_deb = run_capture(["dpkg-query", "-W", "-f", "${Version}", "libssl-dev"])
    libpq_deb = run_capture(["dpkg-query", "-W", "-f", "${Version}", "libpq-dev"])

    openssl_found = first_version(openssl_pc, r"(\d+(?:\.\d+)*)")
    libpq_pc_ver = first_version(libpq_pc, r"(\d+(?:\.\d+)*)")
    openssl_cli_ver = first_version(openssl_cli, r"OpenSSL (\d+(?:\.\d+)*)")
    libpq_cli_ver = first_version(pg_config, r"PostgreSQL (\d+(?:\.\d+)*)")
    libpq_header_ver, libpq_header_path = libpq_header()

    if openssl_deb:
        print(f"libssl-dev package: {openssl_deb}")
    if libpq_deb:
        print(f"libpq-dev package: {libpq_deb}")
    if openssl_cli:
        print(f"openssl version: {openssl_cli}")
    if pg_config:
        print(f"pg_config on PATH: {pg_config}")
    if libpq_header_path is not None:
        print(f"libpq header: {libpq_header_path} ({libpq_header_ver})")

    if not openssl_found:
        print(
            "ERROR: could not read an OpenSSL version from pkg-config. "
            "Install libssl-dev (pkg-config module 'openssl').",
            file=sys.stderr,
        )
        return 1
    if libpq_header_ver and libpq_pc_ver and versions_differ(libpq_header_ver, libpq_pc_ver):
        print(
            "ERROR: libpq headers and pkg-config disagree. "
            f"{libpq_header_path} reports {libpq_header_ver}, "
            f"pkg-config --modversion libpq reports {libpq_pc_ver}. "
            "CMake compiles against those headers, so they must match the module.",
            file=sys.stderr,
        )
        return 1
    libpq_found = libpq_header_ver or libpq_pc_ver
    if not libpq_found:
        print(
            "ERROR: could not read a libpq version from its headers or pkg-config. "
            "Install libpq-dev (pkg-config module 'libpq').",
            file=sys.stderr,
        )
        return 1
    if libpq_cli_ver and versions_differ(libpq_cli_ver, libpq_found):
        print(
            "note: pg_config on PATH reports PostgreSQL "
            f"{libpq_cli_ver}; the libpq headers CMake compiles against "
            f"report {libpq_found}. The floor is applied to those headers."
        )

    if openssl_cli_ver and versions_differ(openssl_found, openssl_cli_ver):
        print(
            "ERROR: OpenSSL version mismatch. "
            f"pkg-config reports {openssl_found}, `openssl version` reports {openssl_cli_ver}. "
            "Refusing to compare a floor against two different OpenSSL builds.",
            file=sys.stderr,
        )
        return 1

    ok = True
    ok = check_one("OpenSSL", openssl_found, openssl_floor, openssl_cli or "") and ok
    libpq_detail = libpq_header_path.as_posix() if libpq_header_path is not None else (pg_config or "")
    ok = check_one("libpq", libpq_found, libpq_floor, libpq_detail) and ok
    if not ok:
        return 1
    print("dependency versions meet the configured floors")
    return 0


if __name__ == "__main__":
    sys.exit(main())
