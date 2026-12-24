# 🐴 SecureSeaHorse SIEM v5.1.2 — split layout

Two fully independent programs in one repo. Each folder builds on its own —
no shared build, no shared CMake, no cross-folder includes.

```
SecureSeaHorse/
├── server/          # Central analysis server  → binary: SeaHorseServer
├── client/          # Endpoint telemetry agent → binary: SeaHorseClient
├── installer/       # Linux installer; Windows NSIS script (not supported yet)
├── docs/            # User manual + phase changelogs
├── CHANGELOG.md     # v1.0.1 → v5.1.2 history with rationale
├── ROADMAP.md       # v5.x → v10 plan
├── LICENSE
└── .gitignore
```

## Build everything (one command)

```bash
cmake -S . -B build && cmake --build build -j    # builds server + client
```

The two programs are still fully independent -- build either on its own with the
per-folder steps below.

## Build the server

```bash
cd server
mkdir build && cd build
cmake .. && make -j$(nproc)          # Linux
# or: cmake .. -DCMAKE_TOOLCHAIN_FILE=<vcpkg>/scripts/buildsystems/vcpkg.cmake  (Windows)
./SeaHorseServer --config server.conf
```

Requires OpenSSL 3.0+ and PostgreSQL client libs (libpq). Configs, sigma
rules, threat-intel feeds, and the USB whitelist are staged into the build
directory automatically. CMake stops if the libraries it finds are older
than the floors in the next section.

## Server source: in-tree or fetch

The root superbuild (`cmake -S .`) takes the analysis server from one of two
places. `server/` stays in this repository either way, and `cmake -S server`
always builds that in-tree copy.

* **`intree` (default).** `-DSIEM_SERVER_SOURCE=intree`, or omit the option.
  Builds `server/` from this clone. No credentials. This is what an anonymous
  public clone uses, and what the existing Linux and Windows CI jobs use.
* **`fetch`.** `-DSIEM_SERVER_SOURCE=fetch`. CMake FetchContent clones
  `https://github.com/FluffyHorizon1/SecureSeaHorseServer.git` and checks out
  `SEAHORSE_SERVER_REF` in the root `CMakeLists.txt`. That variable is the
  full 40-character commit SHA passed as `GIT_TAG`. The repository is
  private, so git needs read access to it. With `BUILD_TESTS` on, the pinned
  repository's own ctest suite is registered. This repo's `tests/` is not
  added in fetch mode: those targets compile the in-tree `server/src` headers
  and reuse the same target names.

### Bumping the pin

`SEAHORSE_SERVER_REF` is `ca255c4be8e9fb719b54230f8f5b0827f965d1e8`, the
`master` tip of SecureSeaHorseServer on 10 Dec 2026. The previous pin
`eb25d3540833b2b025781db33cd8f78a2840ba6c` was the head of pull request #2
before the 2 Dec 2026 history rewrite. That object is not in the repository
(`unable to read tree`), and #2 closed without merging. For a later server
change, land it on SecureSeaHorseServer `master`, then bump this SHA. The
default stays `intree`.

The `Linux (server fetch)` CI job configures with `-DSIEM_SERVER_SOURCE=fetch`.
It rewrites only the SecureSeaHorseServer GitHub URL with the
`SEAHORSE_SERVER_READ_TOKEN` secret. Fork pull requests do not receive that
secret; the job skips with a notice instead of failing.

## Build the client

```bash
cd client
mkdir build && cd build
cmake .. && make -j$(nproc)
./SeaHorseClient --config client.conf
```

Requires OpenSSL only — the agent has no database dependency.

## Supported library versions

Configure fails when the OpenSSL or libpq CMake finds is older than the
floor below. CI prints the version it found and applies the same comparison:
the `dependency-versions` job on every push and pull request, and a weekly
scheduled run of that check against the Linux runner image. The Windows
build applies the floor while it configures the vcpkg libraries.

| Library | Minimum | Used by | Why this floor |
| --- | --- | --- | --- |
| OpenSSL | 3.0.0 | server, client, tests, fuzz | TLS and digest code uses the OpenSSL 3 API (`SSL_get1_peer_certificate`, EVP). OpenSSL 1.1.1 is not a supported build. |
| libpq | 14.0.0 (PostgreSQL 14 client) | server | Same PostgreSQL client floor the server docs already require. The endpoint agent does not link libpq. |

A version that compares older than the floor stops configure, and stops the
`dependency-versions` job, with the library name, the version that was
found, and the floor. Newer releases are accepted. The job log records the
exact versions for that run. For libpq, that version is `PG_VERSION_NUM` in
the `pg_config.h` next to the libpq pkg-config module — the header CMake
compiles against. A `pg_config` from another PostgreSQL client earlier on
`PATH` is printed and is not the version compared to the floor. The numeric
floors live in `cmake/siem_dependency_versions.cmake`; CI reads those lines
so the workflow and the build cannot drift apart.

## Certificates

Both programs need mTLS certs (see `server/certs/README.md` and
`client/certs/README.md`). The shipped configuration files look for them in
`certs/` under the directory a program is started from. For a first run from
the build directory of "Build everything", from the root of the clone:

```bash
SEAHORSE_PREFIX="$PWD/build" ./installer/install_linux.sh certs
cd build
./server/SeaHorseServer --config server.conf     # in one terminal
./client/SeaHorseClient --config client.conf     # in another
```

For an installed host, `sudo ./installer/install_linux.sh certs` creates them in
`/opt/seahorse/certs` and copies them to the installed server and agent. See
sections 3 and 5 of the user manual.

## Docs

Full feature documentation lives in `docs/USER_MANUAL.md`. Version history
with per-release rationale is in `CHANGELOG.md`; the forward plan through
v10 is in `ROADMAP.md`.
