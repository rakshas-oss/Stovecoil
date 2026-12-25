# Crawler interoperability

> **Plain-language guide:** HTTP is the web protocol, WASM is WebAssembly and NUMA describes memory locality. The three crawler identities stay distinct. See the [glossary of abbreviations and terms](GLOSSARY.md).

**Status:** bounded Stovecoil-side intake, durable local queue, and local operator review commands are implemented. Source-side emitters and remote ingestion remain separate work.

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
- 10,000 retained observations per intake/queue instance;
- 16 KiB serialized envelope;
- source-instance ID up to 128 bytes and observation ID up to 256 bytes;
- target and endpoint up to 2 KiB each;
- summary up to 2 KiB;
- at most 32 metadata entries, with 128-byte keys and 1 KiB values;
- no silent eviction when capacity is reached.

Duplicate identity is the tuple `(source, source_instance, observation_id)`. Repeated submissions return the original queue sequence and do not allocate another record.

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

## Durable queue and review lifecycle

`DurableCrawlerQueue` is an opt-in, local, single-host queue backed by a versioned JSON snapshot. An exclusive OS advisory lock prevents concurrent writers to the same queue path. The queue retains at most 10,000 observations and rejects new unique records at capacity; it never silently evicts older records. Each observation remains bounded by the existing 16 KiB wire limit, and the complete snapshot is capped at 64 MiB.

Each mutation writes a unique sibling temporary file, syncs its contents, atomically renames it over the snapshot, and syncs the parent directory on Unix. A failure before rename leaves the prior snapshot authoritative. If rename succeeds but directory sync fails, the API reports `CommittedButDurabilityUnconfirmed`; the caller must reopen and inspect before retrying because the new snapshot may already be visible. The snapshot is validated on open; malformed, unsupported, duplicate-identity, or inconsistent sequence state fails closed.

Stable identity remains `(source, source_instance, observation_id)`. Replayed submissions return the original queue sequence. Review decisions are one-way: pending records may be approved, rejected, or deferred once. Reviewer identity, timestamp, and rationale are required and persisted with the source observation.

Only `production_http` asset, service, and endpoint candidates are eligible for inventory promotion. NUMA placement/collection telemetry and Chaos Crawler adversarial or synthetic observations remain reviewable evidence but cannot be promoted through this path. Approval creates a provenance-preserving inventory entry only. It does not create `NetworkAuthorization`, resolve DNS, pin addresses, create a live probe request, or dispatch assessment work. Live assessment still requires the independent authorization-first workflow described in Live network probing authorization.

## Operator CLI

The local CLI can inspect and review an existing queue without connecting to any crawler or network endpoint:

```sh
# Read-only inventory of retained observations and their review states
cargo run -p stovecoil-cli -- crawler-list --queue ./state/crawler.json

# Make a one-way review decision for a queue sequence
cargo run -p stovecoil-cli -- crawler-review \
  --queue ./state/crawler.json \
  --sequence 12 \
  --decision approve \
  --reviewer operator-1 \
  --rationale "Confirmed against approved inventory record"
```

The queue's exclusive lock applies to both commands. A review decision is terminal; there is no in-place edit or second decision. If a write reports durability uncertainty, reopen the queue and inspect the record before retrying. CLI output uses escaped debug formatting for untrusted crawler strings to avoid terminal control-sequence injection.

This CLI is a local operator surface, not a remote service, authentication system, or distributed broker. The reviewer identifier is recorded provenance; deployment operators remain responsible for authenticating the person invoking the command and protecting the queue file.

## Performance and interoperability

The adapter is opt-in and called only when a host chooses to submit an observation. It introduces no required crawler callback, network round trip, broker dependency, WASM runtime dependency, or background worker. The three source-specific methods validate the source and permitted kind before common bounded validation and deduplication.

The repository includes a wire-format guide and one JSON conformance fixture per source. Source-side emitters and integration conformance in the respective crawler repositories remain separate work. The current Stovecoil-only work does not modify YuKKi-OS or Overhauled.

The queue is not a distributed broker, off-host backup, tamper-proof audit log, or remote ingestion service. Filesystem durability and backup behavior require deployment-specific qualification.


## Recursive execution observation profiles

Envelope v1 remains unchanged. An additive v2 contract is defined in [Recursive execution observations](RECURSIVE_EXECUTION_OBSERVATIONS.md), with a strict schema and conformance fixture. V2 can preserve bounded nested evidence for encoder, processing, transport, placement, and runtime stages. Stovecoil records observed, derived, or unknown attributes; it does not synthesize schedules, select execution approaches, or admit work. The v2 schema and fixture are contract artifacts pending Rust intake validation and source-emitter integration.

## Queue backup and restore

The local queue exposes `backup_to` and `restore_from` for operator-managed snapshots. Backup validates the in-memory snapshot, writes and syncs a unique temporary file, and publishes it with a no-overwrite hard link; an existing backup is never replaced. Restore reads at most 64 MiB, validates schema version, record bounds, sequence continuity, stable-identity uniqueness, review metadata, and promotion eligibility, then commits through the queue's existing write-sync-rename path. The destination queue must be opened normally first, so its exclusive writer lock remains held during restore.

Backups preserve queue sequence numbers, source identity, original observations, and all review decisions. Restore replaces the destination snapshot; it does not merge records. Operators should restore into a new or explicitly selected destination and retain the source backup. A backup publication or restore that reports durability uncertainty may already be visible; inspect the destination before retrying. These APIs provide local snapshot handling, not off-host replication, encryption, tamper evidence, or filesystem power-loss qualification.


## Crash-recovery qualification

The queue's persistence regression suite injects process-loss boundaries at two points: after the replacement snapshot's temporary file is synced but before rename, and immediately after rename but before the parent-directory sync. The first case must leave the prior committed snapshot readable; an orphan temporary file is ignored during open. The second is reported as `CommittedButDurabilityUnconfirmed`; reopening must inspect the destination because the renamed snapshot may already be visible. These deterministic tests validate application-level recovery decisions, not physical power-loss behavior or every filesystem's guarantees. Deployment qualification still requires testing on the actual supported filesystems and mount options.

## Release baseline: v0.1.0

The released integration surface includes three distinct source adapters and conformance fixtures, bounded versioned intake, an opt-in durable local queue, restart/replay validation, bounded local backup/restore, operator review, and one-way promotion of eligible production HTTP observations into the durable asset inventory. Asset lifecycle history is append-only and operator-authored.

The NUMA-aware crawler, production HTTP/WASM crawler, and Chaos Crawler retain separate responsibilities. Stovecoil does not schedule or execute them. Source-side emitter changes and remote ingestion are not included. Queue persistence tests cover deterministic application-level crash boundaries; they do not establish physical power-loss safety or off-host disaster recovery.


## Hybrid platform capability evidence

Platform capability observations are a separate contract from crawler envelopes. The additive v1 schema and Rust validation API are documented in [Platform capability evidence](PLATFORM_CAPABILITY_EVIDENCE.md). Platform adapters can report normalized OS, architecture, ABI, CPU, NUMA, accelerator, WASM runtime, sandbox, process-isolation, and network facts. The snapshot is bounded to 64 facts and 32 KiB, preserves evidence provenance, and distinguishes stable facts from volatile availability.

This does not change the three crawler source identities or grant Stovecoil scheduling authority. Stovecoil records evidence only; YuKKi-OS builds its local runtime registry and rechecks live constraints at admission; Overhauled reports realized execution. Remote advertisements are not admission proof, unknown is not unsupported, and stale volatile observations must not be treated as current availability. No periodic polling, remote ingestion endpoint, OS-specific discovery implementation, YuKKi-OS change, or Overhauled change is included in this contract PR.
