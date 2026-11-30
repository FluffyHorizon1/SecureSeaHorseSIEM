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
directory automatically.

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

`SEAHORSE_SERVER_REF` is currently the head of SecureSeaHorseServer pull
request #2 (`eb25d3540833b2b025781db33cd8f78a2840ba6c`), which is not merged
yet. After #2 merges, set `SEAHORSE_SERVER_REF` to that merge commit. For a
later server change, merge it in SecureSeaHorseServer first, then bump this
SHA to the new commit. The default stays `intree`.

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
