# Changelog

All notable Stovecoil changes are documented here. Release tags are the versioned source of truth.

## [v0.1.0] - 2026-12-12

First published release of the authorization-controlled security assessment, asset intelligence, and operator-governed workflow platform.

### Added

- Rust workspace with typed authorization policy, deterministic synthetic assessment, and bounded asynchronous HTTP(S) assessment transport for explicitly authorized HEAD and GET requests.
- Per-assessment aggregate request, concurrency, and request-start rate admission; finite pending reservations; cancellation; bounded batch preflight; durable local assessment lifecycle and attempt records; and authorization-fingerprinted versioned receipts.
- Bounded, versioned crawler observation intake for three distinct sources: production network asset/WASM HTTP crawler, YuKKi-OS NUMA-aware crawler, and Chaos Crawler.
- Opt-in durable local crawler queue with stable-identity replay, operator review, bounded backup/restore, and deterministic crash-recovery boundary tests.
- Durable operator-curated asset inventory with production-HTTP-only reviewed import, operator-supplied CPE 2.3 and criticality, source provenance, and append-only reconfirm/change/retire/reactivate lifecycle events.
- Bounded NVD CVE 2.0, CISA KEV, and Canadian Cyber Centre intelligence ingestion and reconciliation, including source provenance and conservative CPE correlation.
- Bounded FIRST EPSS CSV import, provenance-preserving sidecar snapshots, freshness evaluation, and deterministic review ranking.
- Cross-platform quality gates covering formatting/lint and full workspace tests on Ubuntu and Windows.

### Security and correctness

- CPE 2.3 wildcard-edge validation corrected to reject non-conformant embedded/mixed wildcard placements while preserving permitted boundary and escaped-literal forms.
- Inventory promotion, crawler intake, vulnerability correlation, and triage remain separate from target authorization and live assessment dispatch.
- Malformed, ambiguous, incomplete, or stale intelligence remains explicitly indeterminate/unknown rather than being promoted to a confident low-risk result.

### Known limitations

- Live assessment is not production-ready; independent security review and deployment qualification remain outstanding.
- Assessment, crawler queue, inventory, and intelligence stores are local single-host stores, not distributed or tamper-evident audit systems.
- Receipts are validation records, not digital signatures or proof of the actual peer socket address.
- Full NISTIR 7696 CPE conformance vectors and fuzzing remain incomplete; NVD match-criteria pagination/cache remains future work.
- Source-side crawler emitter changes and remote ingestion are not included.
- Overhauled native adapter, YuKKi-OS supervised worker adapter, signed approval/audit chain, multi-host coordination, off-host replication, and filesystem power-loss qualification remain future work.
- The Cargo workspace declares `UNLICENSED`; no open-source license is granted by this release.
