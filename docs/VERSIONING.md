# Stovecoil versioning

> **Plain-language guide:** A version is a distinct release. CI is an automatic software check and a source release is not automatically a package upload or audit. See the [glossary of abbreviations and terms](GLOSSARY.md).

## Current release state

- **Latest published GitHub release:** [v0.2.0](https://github.com/rakshas-oss/Stovecoil/releases/tag/v0.2.0), published 2026-12-24.
- **Workspace package version:** 0.2.0 (published), declared in the root `[workspace.package]` section of `Cargo.toml` and inherited by all three workspace crates.
- **Published package channels:** the GitHub source release is published. Do not infer a crates.io upload or OCI image publication from the GitHub release.
- **Release status:** v0.2.0 is tagged and published; the Unity UPM package remains independently versioned at 0.1.0.

## Branch and release baseline

- **Published source:** [`v0.2.0`](https://github.com/rakshas-oss/Stovecoil/releases/tag/v0.2.0) ([`98e2270dd689`](https://github.com/rakshas-oss/Stovecoil/commit/98e2270dd689b2a877d4350fe001bdfb4b8267ea5a91ce1412a6257b31703ef8)).
- **Release branch:** [`release/v0.2.0`](https://github.com/rakshas-oss/Stovecoil/tree/release/v0.2.0) — initialized at the exact published source commit.
- **Development branch:** [`main`](https://github.com/rakshas-oss/Stovecoil/tree/main) — may contain later fixes; not itself a released baseline.

Use the immutable tag for reproducible checkouts and citations. The release branch starts at the exact published commit and is available for release-specific maintenance; `main` remains the integration branch. Older releases remain accessible by tag and need no extra branch unless maintenance warrants one.

## v0.2.0 published scope

Development baseline: [`0ba95100`](https://github.com/rakshas-oss/Stovecoil/commit/0ba9510022ab505b1b5e1b6e65e662d4012b209b56d0ecf5a9dc121c5b2d2d1b).

The v0.2.0 release includes bounded recursive execution observation v2 and source-emitter interfaces ([#61](https://github.com/rakshas-oss/Stovecoil/pull/61), [#76](https://github.com/rakshas-oss/Stovecoil/pull/76)), bounded platform capability evidence ([#71](https://github.com/rakshas-oss/Stovecoil/pull/71)), and borrowed native capability mask translation ([#72](https://github.com/rakshas-oss/Stovecoil/pull/72)). The opt-in Unity package `com.rakshas.stovecoil` 0.1.0 ([#77](https://github.com/rakshas-oss/Stovecoil/pull/77)) emits local compute-shader capability observations and supplies Rust schema-validation fixtures. Unity reports are evidence only, not attestation, asset promotion, authorization, live assessment dispatch, or scheduling eligibility. Existing v1 intake remains supported; Unity Editor/player qualification and independent security review remain outstanding.

The paired YuKKi-OS v6.31.0 and Overhauled v1.20.0 releases are independent, not workspace dependencies.

| Working factor | In release | Evidence boundary |
|---|---|---|
| Observation intake | Bounded v2 envelope and source emitters; v1 compatibility | v2 in-memory only; it does not promote, authorize or dispatch |
| Capability evidence | Native capability masks and opt-in Unity observations | Evidence only, not device attestation or scheduling authority |
| Qualification | [Linux/Windows workspace tests and formatting/lint](https://github.com/rakshas-oss/Stovecoil/actions/runs/51679193808) passed; [RustSec](https://github.com/rakshas-oss/Stovecoil/actions/runs/51679193890) passed | No independent security audit, live-assessment production readiness or Unity Editor qualification |

## v0.1.0 published release scope

The first release establishes the authorization-controlled assessment and intelligence platform: bounded intake for the production HTTP/WASM, NUMA-aware, and Chaos Crawler observation sources; a durable local crawler queue with operator review; a durable operator-curated asset inventory and lifecycle history; NVD, CISA KEV, Canadian Cyber Centre and EPSS intelligence workflows; and a bounded authorization-first live HTTP assessment foundation.

The release passed the documented formatting/lint and Ubuntu/Windows workspace checks. Those checks are not an independent security audit. Live assessment remains non-production-ready pending independent security review and deployment qualification. Local stores remain single-host; receipts are not digital signatures or proof of the actual peer socket address.

## Workspace version policy

All three Rust workspace crates inherit one release version from the root workspace manifest:

- `stovecoil-core`
- `probe-engine`
- `stovecoil-cli`

A coordinated Stovecoil release updates the root workspace version and verifies the generated root `Cargo.lock` package entries together. The current repository does not track Cargo.lock; its Resolve Cargo lockfile workflow generates and validates an artifact for each candidate. Do not claim a checked-in lockfile was refreshed. Do not independently bump one crate unless the workspace is intentionally split into separately released packages. The independent versions of Overhauled and YuKKi-OS are not Cargo workspace dependencies and must not be copied into Stovecoil's version fields.

Use semantic versioning based on the public Rust API, CLI behavior, persisted data formats, and crawler-intake contracts:

- **Patch:** compatible correctness, security, documentation, or maintenance changes that do not alter supported behavior or serialized contracts.
- **Minor:** additive compatible APIs, CLI capabilities, optional integrations, or versioned schema support.
- **Major:** breaking public API/CLI behavior, incompatible persisted-state changes, or incompatible wire/schema changes.

Do not treat a new internal implementation or a documentation-only edit as sufficient reason to manufacture a release number. Record unreleased work separately until a release candidate is justified by merged changes and validation.

## Compatibility boundaries

- The three crawler roles remain separate: the production HTTP/WASM crawler collects network assets; YuKKi-OS owns NUMA-aware distributed placement and worker lifecycle; Chaos Crawler owns controlled adversarial data generation and scenario execution.
- Stovecoil consumes observations and preserves provenance. It does not own crawler execution, scheduling, or authorization for crawler-originated targets.
- Observation intake, inventory promotion, vulnerability correlation, and triage do not authorize or dispatch live assessments.
- Live assessment remains explicitly operator-authorized, bounded, cancellable, and subject to pinned target addresses.
- Local assessment, queue, inventory, and intelligence stores are not distributed or tamper-evident audit services.

## Release verification checklist

Before creating a release tag:

1. Confirm the intended version in the root workspace manifest and all inherited crate metadata.
2. Run `cargo fmt --all -- --check`, strict Clippy, `cargo test --workspace --locked`, and `cargo package --workspace --no-verify` or the repository's current package-validation equivalent.
3. Generate `Cargo.lock` using the existing Resolve Cargo lockfile workflow and verify workspace package entries match the manifest; use the resolved lock for locked validation.
4. Exercise crawler-source conformance fixtures, bounded queue recovery/replay, operator review and production-HTTP-only inventory promotion.
5. Exercise authorization preflight, pinned-address enforcement, redirect/proxy restrictions, request/concurrency/rate budgets, cancellation, receipt validation, and durable attempt retrieval.
6. Validate intelligence-feed bounds, source provenance, stale/indeterminate handling, CPE matching boundaries, and EPSS freshness behavior.
7. Confirm docs, changelog, release notes, and the GitHub release describe only implemented and validated behavior; retain the explicit non-production-ready live-assessment qualification.
8. Create the tag and GitHub Release only after the exact candidate passes CI. Verify any crates.io or OCI publication separately.

## Release history

- **v0.2.0** — published 2026-12-24; bounded v2 evidence and opt-in Unity capability observations.
- **v0.1.0** — published 2026-12-12; first authorization-controlled assessment and intelligence platform release. See [CHANGELOG.md](../CHANGELOG.md).
