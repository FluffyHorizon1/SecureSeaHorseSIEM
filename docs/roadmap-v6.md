# SecureSeaHorse SIEM: v5.1.x to v6

This is the path from the v5.1.x line to a v6 that can be held up against the v4-era general-availability criteria: SOC 2 Type I readiness, SLSA build level 3, and an independent penetration test. Those three are launch criteria. This document does not say any of them is met, and it does not authorise a tag, a GitHub release, a host move, a repository-setting change, or spend.

The public release on this line is **v5.1.1**. `VERSION` is `5.1.1`. A git tag runs the release workflow, so creating a tag is a release. Tags stay with Mort.

## Where v5.1.x actually is

Phases 26–35 (build restoration through an honest v5.1) are the consolidation line described in `docs/ROADMAP_v5.1.md`. What is on `main` after the v5.1.1 tag, and still unreleased:

- Client-certificate device binding defaults to `enforce`. `warn` and `off` are explicit opt-outs.
- Chimera deception ingest (`CHIMERA-DECEPTION/1` on message `0x0D`) is implemented and **off by default** (`chimera_ingest_enabled = false`). With the flag off, `0x0D` is an unknown message type.
- CI has a single `ci-pass` gate, OpenSSL and libpq version floors, a coverage job, an end-to-end smoke job (PostgreSQL and mTLS), and a tag-only release workflow that does not run on branch pushes or pull requests.
- CodeQL and gitleaks run on the public repository.

Still not a detector, or still off, until a reviewed change says otherwise:

- Syslog UDP 514 and the CEF/LEEF forwarder. A TLS listener on TCP 6514 is specified and, while it is unmerged, the shipped default remains no listener.
- SOAR, WebSocket live stream, USB monitor, agent auto-update, and OIDC. Their keys stay unread or false. `docs/DETECTIONS.md` is the list of what a detection claim may say.
- The product does not ship a backup scheduler or a retention policy (`docs/PILOT_READINESS.md`).
- The in-tree `server/` directory is what a public clone builds. Fetching the private SecureSeaHorseServer repository is optional and is not the default.

v6 does not start by turning those flags on. It starts from a tree whose defaults match the code.

## The three criteria, as evidence

### SOC 2 Type I readiness

Type I is a point-in-time description of whether the control design exists. It is not a Type II report on whether the controls operated over a period, and it is not an attestation this repository can award itself.

Readiness here means an auditor could be shown:

- How a change lands: pull request, CI on that commit, review of that exact commit, then Mort's decision to tag. The tag is the release.
- How access to the release tag, the signing material, and the SIEM host is limited. The certificate-authority key stays where it is. This roadmap does not move it.
- How secrets are kept out of the public tree (gitleaks, no committed keys; test certificates are generated when a test runs).
- What the product does not do: no shipped backup schedule, no retention job, chimera and any future syslog listener off until an operator enables them.
- The vendor and subprocessors list, and an incident path, written as they are operated rather than as a brochure.

An engagement with an auditor is a decision for Mort. Nothing in this file spends money or signs a letter.

### SLSA level 3

Level 3, in the SLSA build track, asks for a hardened build that produces a provenance attestation the consumer can check, from a platform that isolates the build from the maintainer. The tag-only release workflow already builds the Linux server and agent and the Windows agent, writes an SPDX SBOM and `SHA256SUMS`, signs those files with keyless cosign, and records SLSA build provenance with `actions/attest-build-provenance`. `publish` is the only job that creates a GitHub Release, and it waits on the `release` environment. A dry run does the build and the attestation and does not publish. That workflow has not run for a tag newer than v5.1.1, and a GitHub-hosted runner is not an isolated builder we operate. This is not level 3.

The gaps that have to close before anyone says SLSA L3:

- A tag Mort creates, so the provenance, signatures, and SBOM exist for a real release candidate and can be verified. Adding that machinery was already done. Turning it on is the tag, which stays with Mort.
- The tag created only for a commit whose CI is green and whose review names that commit. Branch protection and required reviews are repository settings. They are not changed from a pull request.
- Dependencies pinned tightly enough that a tag rebuild is the same source. The OpenSSL and libpq floors are a minimum, not a lock of every transitive action. The release actions are pinned by commit.
- No force-push of a release tag, and no workflow that tags on its own.

### Independent penetration test

The launch test is a third party against one release candidate, not a scan of a moving `main`. The candidate includes the agent mTLS listener, the REST API with authentication required, device binding in `enforce`, and whatever optional ingest (chimera, TLS syslog) the candidate actually turns on. Findings come back as pull requests. Fixing them does not by itself create a tag.

Choosing the firm, the scope, and the rules of engagement is a spend decision for Mort. This roadmap does not book one.

## Order of work toward v6

1. **Finish the v5.1.x truth gap, still untagged.** Shipped `server.conf` keys that claim a feature is on are read by the server. Optional ingest stays default-off. Docs (`docs/DETECTIONS.md`, `docs/USER_MANUAL.md`, `docs/THREAT_MODEL.md`) match the binary. Open pull requests land only after green CI and a review of that head. No tag.
2. **One release candidate, still not tagged until Mort says so.** The candidate is a commit on `main` with `ci-pass` green, including the smoke job. `VERSION` moves only in the pull request Mort has agreed will be the release. The tag, when he makes it, is that commit and no other.
3. **Control pack for SOC 2 Type I readiness.** A short map from each control to the workflow, the threat model, or an explicit gap (backup, retention, auditor). Written so an auditor can find the evidence. Not a report that says the audit is done.
4. **Exercise the provenance that is already in the tag workflow.** Do not add a second release workflow and do not add a workflow that tags. When Mort tags a candidate, check that the SBOM, cosign bundles, and SLSA provenance verify. Branch protection stays a repository setting.
5. **Pentest candidate.** Freeze the commit from step 2 (or a later commit that contains the provenance work, if Mort wants the tester to see that build). Hand over the build and the threat model. Track findings as issues and pull requests. A retest is a separate decision.
6. **Call it v6.0 only when the three packs exist and Mort accepts them.** The packs are: the control narrative an auditor can read, provenance a third party can verify, and a pentest report on the commit that was tested. Missing any one of them, the version stays on the 5.1 line.

Supervised scoring on labelled alerts, and any model-backed triage, stay behind that. `docs/ROADMAP_v5.1.md` already deferred them. They are not a substitute for the three criteria.

## What this line will not do

- Create a tag, a GitHub release, or a deploy.
- Change repository visibility, branch protection, or Actions permissions.
- Put a private key, a CA key, or a production certificate in the tree.
- Turn chimera ingest or a syslog listener on in the shipped configuration.
- Move the SIEM host, or read the certificate-authority key.
- Hire an auditor or a pentest firm. Those are listed below as decisions, not as tasks already approved.

## Decisions needed before v6.0 can be declared

1. Whether v5.1.x gets another tag at all before the v6 candidate, and which commit.
2. Whether the SOC 2 effort is Type I readiness only, and who the auditor is.
3. Whether to tag a candidate so the existing provenance, signatures, and SBOM are produced, and whether branch protection is in scope (repository settings). Provenance generation is already in the tag workflow.
4. The pentest scope, the build they are allowed to test, and the budget.
5. Whether the public tree remains the place development happens, or whether a private tree becomes canonical. Until that is decided, public clones build `server/`.
