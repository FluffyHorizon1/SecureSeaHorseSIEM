# Releasing SecureSeaHorse

The release workflow is `.github/workflows/release.yml`. It runs when a tag
matching `v*.*.*` is pushed, and it can be started by hand as a dry run.
Branch pushes and pull requests do not run it. `ci.yml` lints the workflow
file on those events.

## Create the `release` environment first

The job that creates the GitHub Release and uploads its assets is named
`publish`. It is the only job that uses the GitHub Environment named
`release`.

A maintainer has to create that environment, with required reviewers, before
the first tagged release. This repository's workflows do not create the
environment and do not change repository settings.

Create it under Settings → Environments → New environment, name it exactly
`release`, and add the people who must approve a release. Do that before
pushing a `v*.*.*` tag. If the environment does not exist when `publish`
runs, GitHub can create it automatically with no reviewers, and the release
would be published without that approval.

## Tag a release

1. Set `VERSION` to the same `MAJOR.MINOR.PATCH` the tag will use, and land
   that commit on `main`.
2. Tag that commit `vMAJOR.MINOR.PATCH` (the workflow trigger is the glob
   `v*.*.*`) and push the tag. Pushing the tag is what starts the workflow.
   Both packaging jobs stop when the tag does not match `VERSION`, and nothing
   is signed or published. Delete the tag, correct the mistake and tag again.
3. `publish` waits until the required reviewers of the `release` environment
   approve it, then creates the GitHub Release and uploads the assets.

### Pre-release tags

A tag may add a suffix after a hyphen: `v5.2.0-rc1`. The part before the first
hyphen must still be exactly what `VERSION` says, here `5.2.0`. `VERSION`
itself never carries a suffix, because CMake accepts only numbers there. So
the programs of `v5.2.0-rc1` and `v5.2.0` both report `v5.2.0`; the suffix is
only in the tag, the archive names and the GitHub Release, which is marked as
a pre-release.

The workflow does not store a signing key. Checksums and the other release
files are signed with Sigstore cosign using the job's GitHub OIDC token.
SLSA build provenance is recorded for the archives, the SBOM, and
`SHA256SUMS`.

## Dry run

In the Actions tab, open **Release** and choose **Run workflow**. That path
builds, writes checksums, generates the SBOM, signs, and records provenance.
It does not create a GitHub Release and does not upload release assets.
The asset names use the `VERSION` file plus `-dryrun`. A dry run does not
reach the `publish` job, so it does not test that job.
`tests/test_release_workflow.py` runs the step that creates the release with
a stand-in for `gh`, as part of the normal test suite.

## Job graph

```
linux-release ──┐
                ├── sbom ── sign ── publish
windows-agent ──┘
```

| Job | What it does | When it runs |
| --- | --- | --- |
| `linux-release` | Release build of `SeaHorseServer` and `SeaHorseClient` | Tag push and dry run |
| `windows-agent` | Release build of the Windows agent through the image vcpkg OpenSSL | Tag push and dry run |
| `sbom` | SPDX JSON SBOM of the unpacked archives | Tag push and dry run |
| `sign` | `SHA256SUMS`, keyless cosign signatures, SLSA provenance | Tag push and dry run |
| `publish` | GitHub Release in the `release` environment | Tag push only |

`contents: write` is set only on `publish`. `id-token: write` is set only on
`sign`, which is the job that signs and attests.

## Assets

For tag `v1.2.3` the names are:

- `seahorse-server-1.2.3-linux-x86_64.tar.gz`
- `seahorse-agent-1.2.3-linux-x86_64.tar.gz`
- `seahorse-agent-1.2.3-windows-x64.zip` (the agent executable and its OpenSSL DLLs)
- `sbom.spdx.json`
- `SHA256SUMS`
- a `.sigstore.json` bundle next to each of those files

The Linux binaries are dynamically linked. A host that runs them needs
OpenSSL 3.x, and the server also needs libpq from PostgreSQL 14 or newer.
The Windows zip is the agent only.
