# 🐴 SecureSeaHorse SIEM v5.1.1 — split layout

Two fully independent programs in one repo. Each folder builds on its own —
no shared build, no shared CMake, no cross-folder includes.

```
SecureSeaHorse/
├── server/          # Central analysis server  → binary: SeaHorseServer
├── client/          # Endpoint telemetry agent → binary: SeaHorseClient
├── installer/       # Linux + Windows installers (build both programs)
├── docs/            # User manual + phase changelogs
├── CHANGELOG.md     # v1.0.1 → v5.1.1 history with rationale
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
`client/certs/README.md`). Generate a test set with:

```bash
sudo ./installer/install_linux.sh certs
```

## Docs

Full feature documentation lives in `docs/USER_MANUAL.md`. Version history
with per-release rationale is in `CHANGELOG.md`; the forward plan through
v10 is in `ROADMAP.md`.
