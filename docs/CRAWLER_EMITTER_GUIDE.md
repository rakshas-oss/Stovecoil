# Crawler emitter guide

This guide defines how an independently operated crawler can emit Stovecoil observation envelopes. It does not require the crawler to link Stovecoil, share its runtime, or route collection work through Stovecoil.

## Wire contract

The canonical Rust type is `probe_engine::CrawlerObservation`. JSON enum values use stable snake_case names. The existing wire type uses schema version `1`; the opt-in recursive execution observation v2 interface is documented in [Recursive execution observations](RECURSIVE_EXECUTION_OBSERVATIONS.md).

Required top-level fields:
- `schema_version`: integer, exactly `1`;
- `source`: `production_http`, `numa_aware`, or `chaos`;
- `source_instance`: stable deployment/instance identity;
- `observation_id`: stable identity within that source instance;
- `observed_at_unix_ms`: positive Unix timestamp in milliseconds;
- `kind`: source-permitted observation kind;
- `target`: descriptive candidate identifier, not a permission;
- `endpoint`: optional descriptive endpoint; do not include credentials;
- `summary`: short operator-readable description;
- `metadata`: string-to-string map for bounded source-specific fields.

Source and kind compatibility:

| Source | Allowed kinds |
|---|---|
| `production_http` | `asset_candidate`, `service_candidate`, `endpoint_candidate` |
| `numa_aware` | `collection_result`, `placement_telemetry`, `collection_health` |
| `chaos` | `adversarial_signal`, `synthetic_scenario` |

## Hard bounds

- Serialized JSON envelope: at most 16 KiB.
- Retained records per intake instance: at most 10,000.
- `source_instance`: 1–128 UTF-8 bytes.
- `observation_id`: 1–256 UTF-8 bytes.
- `target` and `endpoint`: at most 2,048 UTF-8 bytes each; target is required and non-empty.
- `summary`: 1–2,048 UTF-8 bytes.
- `metadata`: at most 32 entries; keys 1–128 bytes; values at most 1,024 bytes.
- No credentials, cookies, authorization headers, raw response bodies, or unbounded payload blobs in metadata.

## Identity, retries, and ordering

The deduplication key is `(source, source_instance, observation_id)`. Emitters should generate an ID that remains unchanged across retries of the same observation. A corrected or materially new observation should receive a new ID. Stovecoil assigns its own local monotonic intake sequence; this is not a global ordering guarantee across crawler instances.

A repeated identity returns `Duplicate`. Capacity exhaustion returns an error; emitters should apply bounded backoff or retain the observation in their own bounded outbox. Do not retry in a tight loop and do not silently discard records while reporting success.

## Source-specific guidance

### Production HTTP crawler

Emit asset/service/endpoint candidates and bounded protocol metadata. Do not send page bodies or treat a discovered URL as authorization to probe it. Stovecoil does not re-fetch endpoints during ingestion.

### NUMA-aware crawler

Emit collection result and health summaries, plus placement telemetry when useful. Include node/shard identity and the verifier status in metadata. Clearly label heuristic/advisory placement separately from verified placement; Stovecoil does not infer NUMA guarantees from a node ID or a placement request.

### Chaos Crawler

Emit adversarial signals and synthetic scenario results with stable scenario/run IDs. Keep fixture identity explicit. Chaos output is test/research evidence and must not be relabeled as production asset discovery or authorization.

## Compatibility policy

- Unknown schema versions are rejected; they are not silently interpreted as version 1.
- Unknown enum values fail deserialization.
- Additive optional fields require a schema policy decision before rollout; the current Rust struct is strict and does not ignore unknown fields by default.
- Breaking field or semantic changes require a new schema version and an explicit migration/conformance fixture.
- Keep the three source identities and their semantics intact when adapting a crawler.

## Conformance fixtures

The repository keeps one representative JSON fixture per source under `crates/probe-engine/tests/fixtures/crawler/`. The probe-engine test suite deserializes each fixture and submits it through its matching source-specific intake method. These fixtures are the compatibility baseline for future source-side emitters.

## Security boundary

Intake is not authorization. Candidate observations cannot create `NetworkAuthorization`, resolve or pin addresses, create `LiveProbeRequest`, or start `AssessmentExecutionApi`. An operator must separately review the asset and provide an authorization manifest with exact scope and approved pinned addresses before any live assessment.

## Current integration status (v0.1.0)

Stovecoil v0.1.0 implements the versioned intake contracts and source-specific conformance fixtures for the production HTTP/WASM crawler, YuKKi-OS NUMA-aware crawler, and Chaos Crawler. It also includes an opt-in local durable queue with restart recovery, bounded backup/restore, stable-identity replay, and explicit one-way operator review. Only reviewed production HTTP asset/service/endpoint candidates may be imported into the operator-curated inventory.

This repository does not contain source-side emitter changes in the other crawler projects and does not provide a remote ingestion service. The adapters are ingestion boundaries, not crawler execution engines or schedulers. Source-side emitter integration remains separate repository work; YuKKi-OS and the crawler runtimes are not modified by this release.
