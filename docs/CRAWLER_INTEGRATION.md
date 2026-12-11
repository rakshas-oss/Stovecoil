# Crawler interoperability

**Status:** bounded Stovecoil-side intake contract implemented; live crawler connectors and durable queue are not yet implemented.

## Design

Stovecoil accepts observations from three independent crawler systems through one versioned envelope and three source-specific entry points. This is an intake boundary, not a shared crawler runtime. Each crawler retains its own scheduling, transport, execution, storage, and lifecycle.

| Source | Accepted observation kinds | Meaning in Stovecoil |
|---|---|---|
| Production network asset / WASM HTTP crawler | Asset, service, endpoint candidates | Candidate inventory observations from production HTTP collection |
| NUMA-aware crawler | Collection result, placement telemetry, collection health | Distributed collection provenance, shard/node context, placement hints and health |
| Chaos Crawler | Adversarial signal, synthetic scenario | Controlled adversarial observations and reproducible test inputs |

## Envelope

The Rust API exposes `CrawlerObservation` with schema version, source, source-instance identity, stable observation ID, timestamp, kind, candidate target, optional endpoint, short summary, and bounded string metadata.

Hard limits:
- schema version is exactly 1;
- 10,000 retained observations per intake instance;
- 16 KiB serialized envelope;
- source-instance ID up to 128 bytes and observation ID up to 256 bytes;
- target and endpoint up to 2 KiB each;
- summary up to 2 KiB;
- at most 32 metadata entries, with 128-byte keys and 1 KiB values;
- no silent eviction when capacity is reached.

Duplicate identity is the tuple `(source, source_instance, observation_id)`. Repeated submissions return `Duplicate` and do not allocate another sequence. Accepted records receive a local monotonic sequence. The current implementation is an in-memory, single-process intake; it is not durable, distributed, or a message broker.

## Trust and authorization boundary

All crawler output is untrusted candidate data. An accepted observation:
- does not create or modify `NetworkAuthorization`;
- does not resolve DNS or verify a peer address;
- does not create a `LiveProbeRequest`;
- does not start `AssessmentExecutionApi`;
- does not grant access to a host, service, path, or method.

An operator must independently review candidate assets, establish exact scope, supply pinned approved IP addresses, and execute through Stovecoil's existing authorization-first assessment API. CVE/KEV/CVSS and crawler observations remain prioritization or investigative evidence, not proof of exploitability or authorization.

## Source-specific semantics

### Production HTTP crawler

Asset/service/endpoint observations describe what the crawler collected. The adapter does not re-fetch URLs, follow discovered links, resolve DNS, or run a probe. Any endpoint is retained as descriptive data and must be independently checked against the operator's authorization before a live request.

### NUMA-aware crawler

Collection and placement observations preserve node/shard and verifier metadata supplied by the source. Placement is advisory unless the source provides independently verified evidence. Stovecoil does not schedule crawler workers, steer memory, broker crawler work, or add work to the crawler's hot path.

### Chaos Crawler

Adversarial signals and synthetic scenarios remain explicitly marked by source identity and kind. They can inform offline test selection and defensive validation. They are not silently promoted to production asset discoveries or live probe jobs. A chaos-generated URL or payload is not permission to contact a real target.

## Performance and interoperability

The adapter is opt-in and called only when a host chooses to submit an observation. It introduces no required crawler callback, network round trip, broker dependency, WASM runtime dependency, or background worker. The three source-specific methods validate the source and permitted kind before common bounded validation and deduplication.

The repository includes a wire-format guide and one JSON conformance fixture per source. The durable queue is an opt-in Stovecoil-side component; crawler hot paths remain independent. No live connector or remote ingestion endpoint is introduced. The current Stovecoil-only work does not modify YuKKi-OS or Overhauled.


## Durable queue and review lifecycle

DurableCrawlerQueue is an opt-in, local, single-host queue backed by a versioned JSON snapshot. Open it with an operator-selected state path. An exclusive OS advisory lock prevents concurrent writers to the same queue path. The queue retains at most 10,000 observations and rejects new unique records at capacity; it never silently evicts older records. Each observation remains bounded by the existing 16 KiB wire limit, and the complete snapshot is capped at 64 MiB.

Each mutation writes a unique sibling temporary file, syncs its contents, atomically renames it over the snapshot, and syncs the parent directory on Unix. A failure before rename leaves the prior snapshot authoritative. If rename succeeds but directory sync fails, the API reports CommittedButDurabilityUnconfirmed; the caller must reload before retrying because the new snapshot may already be visible. The snapshot is validated on open; malformed, unsupported, duplicate-identity, or inconsistent sequence state fails closed.

Stable identity remains (source, source_instance, observation_id). Replayed submissions return the original queue sequence. Review decisions are one-way: pending records may be approved, rejected, or deferred once. Reviewer identity, timestamp, and rationale are required and persisted with the source observation.

Only production_http asset, service, and endpoint candidates are eligible for inventory promotion. NUMA placement/collection telemetry and Chaos Crawler adversarial or synthetic observations remain reviewable evidence but cannot be promoted through this path. Approval creates a provenance-preserving inventory entry only. It does not create NetworkAuthorization, resolve DNS, pin addresses, create a live probe request, or dispatch assessment work. Live assessment still requires the independent authorization-first workflow described in Live network probing authorization.

This queue is not a distributed broker, off-host backup, tamper-proof audit log, or remote ingestion service. Filesystem durability and backup behavior require deployment-specific qualification.
