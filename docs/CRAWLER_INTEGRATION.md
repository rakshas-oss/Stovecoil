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

The repository now includes a wire-format guide and one JSON conformance fixture per source. Tests deserialize each fixture and submit it through its matching source-specific intake method; enum values use stable snake_case names. See [Crawler emitter guide](CRAWLER_EMITTER_GUIDE.md). These fixtures define the contract for source-side emitters, which remain separate work in the respective crawler repositories. A separately bounded durable queue and operator-reviewed inventory promotion remain future phases. The current Stovecoil-only work does not modify YuKKi-OS or Overhauled.
