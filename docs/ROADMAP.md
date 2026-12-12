# Roadmap

- [x] Rust-first Cargo workspace.
- [x] Typed authorization scope and finite probe budget.
- [x] Deterministic synthetic assessment runner.
- [x] Out-of-scope and budget enforcement tests.
- [x] Draft versioned C ABI contract.
- [x] Normalized NVD CVE 2.0 ingestion and CISA KEV enrichment with source provenance.
- [x] Bounded Canadian Cyber Centre Atom/RSS alert and advisory ingestion.
- [x] Exact CVE-ID correlation with Cyber Centre advisory serials and provenance.
- [ ] Validated product/version extraction for Cyber Centre advisories without CVE identifiers.
- [x] Deterministic Cyber Centre snapshot reconciliation, stable identity fallback, update detection and serializable checkpoints (persistence-neutral).
- [x] Conditional Cyber Centre HTTP requests using ETag/Last-Modified, with no-op handling for 304 responses.
- [x] Conditional CISA KEV requests using ETag/Last-Modified, with no-op handling for 304 responses.
- [x] Bounded NVD incremental modification windows with strict UTC bounds, pagination consistency checks and a 5,000-record ceiling (persistence-neutral).
- [x] Versioned bounded local intelligence snapshots with atomic file commits, checkpoint grouping, corruption checks and explicit feed freshness states.
- [x] Transactional reconciliation of completed NVD, CISA KEV and Cyber Centre results into one durable snapshot; preserve cross-feed provenance and KEV-only CVEs.
- [x] Bounded one-shot NVD/CISA KEV/Cyber Centre sync runner with cursor-based NVD windows, bounded retry/backoff and explicit freshness outcomes; host controls cadence.
- [x] Operator CLI for one-shot and repeat intelligence synchronization with bounded polling interval and cycle-boundary Ctrl-C shutdown.
- [x] Exclusive OS advisory writer lock per local snapshot path; fail closed on concurrent open and release automatically on process exit.
- [x] Recovery regression tests for malformed/truncated snapshots, size-ceiling rejection and orphan temporary-file handling.
- [x] Bounded local snapshot backup and validated atomic restore APIs with regression tests.
- [x] Deterministic queue crash-boundary tests for pre-rename orphan recovery and post-rename durability uncertainty.
- [ ] Deployment-specific durability qualification and off-host backup/restore validation on supported local filesystems.
- [ ] Retention/compaction policy; do not delete records based on age alone.
- [x] Preserve NVD CPE vulnerability flags and version-bound metadata.
- [x] Bounded CPE 2.3 source-to-target matching for NVD dictionary expansions (ANY/NA, permitted wildcards, escaping).
- [x] KEV/CVSS/asset-criticality triage and approval-required probe proposals.
- [x] Resolve NVD CPE match criteria to concrete dictionary CPE names (bounded single-page implementation).
- [ ] Exhaustive NISTIR 7696 conformance vectors and CPE matcher fuzzing.
- [ ] Automatic NVD match-criteria pagination, caching and refresh/checkpointing.
- [x] Durable local operator-curated asset inventory with exclusive writer lock, bounded atomic snapshots, source-identity deduplication, and retained crawler/reviewer provenance.
- [x] Explicit inventory import from approved production HTTP observations with operator-supplied CPE 2.3 and criticality; reject NUMA/Chaos sources and conflicting identities.
- [x] Read-only inventory/CVE triage using conservative CPE matching and stored intelligence records; no network activity or authorization side effects.
- [x] Append-only operator asset lifecycle ledger for reconfirmation, explicit metadata change, retirement, and reactivation; retain provenance and exclude retired assets from active triage.
- [x] Version-2 bounded inventory snapshots with version-1 read compatibility, lifecycle transition validation, and bounded one-pass state projection.
- [x] Bounded FIRST EPSS CSV ingestion with provenance-preserving sidecar snapshots, explicit source/retrieval dates, freshness evaluation, and explainable inventory review ranking.
- [ ] Signed assessment approval manifests and expiry.
- [ ] Test catalogue schema review and provenance format.
- [x] Versioned live-probe receipts bound to an authorization SHA-256 fingerprint, with validation of scope, identity, timestamps, response bounds and pinned candidate addresses.
- [x] Bounded local assessment lifecycle store with atomic snapshot publication, exclusive writer lock, sequenced audit events, and completed/failed/rejected/cancelled attempt retention.
- [x] Single-process live assessment coordinator joining immutable authorization, aggregate admission, durable attempt journaling, receipts, cancellation and fail-closed restart recovery.
- [x] Authorization-first bounded batch execution API with whole-batch preflight, stable job/attempt IDs, sequential dispatch, progress callbacks, cancellation, and durable attempt/receipt retrieval.
- [ ] Tamper-evident signed audit chain, multi-host coordination, and deployment-specific recovery qualification.
- [ ] Asset merge workflow with explicit source-to-survivor lineage and conflict review; do not merge or delete assets implicitly.
- [x] Per-assessment aggregate live-probe request/rate/concurrency admission, bounded reservations and cancellation propagation for waiting/in-flight futures.
- [x] Bounded, versioned in-process intake adapters for production HTTP, NUMA-aware, and Chaos Crawler observations; source-specific validation, provenance, deduplication and capacity rejection.
- [x] Stovecoil-side JSON wire contract with stable snake_case enum values and one source-specific conformance fixture per crawler.
- [x] Emitter compatibility guide documenting identity, retries, field bounds, source semantics, and schema-version policy.
- [ ] Source-side emitters and integration conformance tests in each crawler repository (separate repository work; YuKKi-OS remains untouched).
- [x] Opt-in local durable bounded crawler queue with exclusive writer lock, stable-identity replay, atomic snapshot commits, restart validation, and explicit durability uncertainty.
- [x] One-way operator review decisions with reviewer/timestamp/rationale; only production HTTP asset/service/endpoint candidates can be promoted into provenance-preserving inventory entries.
- [x] Local CLI for read-only crawler queue inspection and explicit one-way operator review decisions.
- [x] Validated local queue backup and atomic restore preserving sequence identity, provenance, and review decisions.
- [ ] Filesystem fault-injection, power-loss, and deployment-specific queue durability qualification; off-host backup/restore.
- [ ] Overhauled C++ adapter and ABI conformance tests.
- [ ] YuKKi-OS job envelope and supervised worker adapter.
- [ ] Synthetic protocol corpus and fuzzing harness.
- [ ] Adaptive ranking with offline evaluation.
- [ ] Independent security review before production live assessment.

## v0.1.0 release baseline

The v0.1.0 release is published at [GitHub Releases](https://github.com/rakshas-oss/Stovecoil/releases/tag/v0.1.0). The completed release scope includes the standalone Rust workspace, bounded authorization and live HTTP assessment foundation, three-source crawler intake and local durable queue, operator-reviewed production-HTTP asset inventory with lifecycle history, NVD/CISA KEV/Canadian Cyber Centre intelligence, EPSS ingestion/ranking, and cross-platform quality gates.

The remaining unchecked items below are intentionally not implied by the release: exhaustive CPE conformance/fuzzing, NVD match-criteria pagination/cache, source-side emitter integrations, native/supervised runtime adapters, signed/tamper-evident audit, multi-host coordination, deployment-specific storage qualification, and independent security review before production live assessment.
