# Recursive execution observations (crawler envelope v2)

> **Plain-language guide:** An observation is an evidence record, not a command. ABI means how compiled code exchanges data; CPU/GPU/NPU are processor types. See the [glossary of abbreviations and terms](GLOSSARY.md).

## Purpose

Stovecoil remains an observation and evidence system. Version 2 can preserve a hierarchical description of an execution that actually occurred, including nested encoder, processing, transport, placement, and runtime attributes. It does **not** invent schedules, generate alternatives, choose a backend, or direct execution.

Schedule generation, recursive candidate expansion, pruning, Chaos tie-breaking, and final admission remain YuKKi-OS responsibilities. Overhauled remains an execution/runtime and accelerator capability provider. Stovecoil records observations emitted by those systems and preserves their provenance.

## Compatibility

- Envelope v1 remains supported without reinterpretation or mutation.
- The new optional `execution_observation` field is available only in envelope v2.
- v2 has a separate JSON Schema at `schemas/crawler-observation-v2.schema.json`.
- Do not silently upgrade v1 records or treat absent v2 fields as negative evidence.
- Unknown schema versions and unknown enum values fail closed.

## Observation model

An execution observation contains a profile identity, its own timestamp, an outcome, and bounded stages. Stages include encoder, processing, transport, placement, runtime, and other. Each stage contains bounded attributes. Attributes may recursively contain child attributes to preserve real hierarchical evidence, such as:

```text
encoder
  codec = av1                 [observed]
  backend = nvenc             [observed]
  rate_control
    mode = cbr                [observed]
    target_bitrate = 8 Mbps   [observed]
  quality
    preset = balanced         [observed]
transport
  protocol = rtp              [observed]
  packet_loss = 0.2 %         [observed]
  jitter = 4 ms               [observed]
placement
  device = gpu                [observed]
  numa_locality = unknown     [unknown]
```

The values above are illustrative only; an emitter must report the actual execution evidence. A requested placement, advertised capability, inferred value, or scheduler preference must not be labeled as an observed result.

## Evidence semantics

- `observed`: directly measured or reported by the identified execution source. Include a stable `evidence_ref` where available and the measurement timestamp.
- `derived`: computed from explicitly identified observations. Include an `evidence_ref` that resolves to the source evidence and document the derivation in the emitter contract.
- `unknown`: the value is unavailable or not verified. Use null where a value slot is required; never fabricate a default.

A derived attribute is not equivalent to a verified capability or hard constraint. Consumers must preserve evidence state, source identity, and freshness. Stale, unknown, or unverified observations must not independently eliminate candidates or authorize execution.

## Resource bounds

The v2 schema limits each execution observation to 16 stages, each stage to 16 attributes, and each attribute to 16 children. Implementations must additionally enforce a maximum attribute nesting depth of 4 and a maximum of 64 attribute nodes across the entire envelope, plus the existing 16 KiB serialized-envelope limit and 10,000-record queue capacity. Reject over-limit envelopes; do not truncate, silently drop children, or recursively expand without a budget.

The depth and total-node limits are runtime validation requirements in addition to JSON Schema validation. The recursive schema alone does not enforce a global depth or node-count budget.

## Scheduling boundary

Stovecoil records what happened. It does not:
- generate or permute candidate schedules;
- infer support for an encoder, codec, accelerator, transport, or placement from an observation;
- decide whether an observed profile should be repeated;
- set scheduler weights or Chaos seeds;
- admit, reject, or dispatch work.

YuKKi-OS may consume validated observations as historical evidence when generating and evaluating future schedule candidates. It must independently check current hard constraints and runtime eligibility at admission. Historical success is not proof of current availability. Chaos remains a tie-break among candidates already equal under measured scheduling criteria.

## Crawler separation

The production HTTP/WASM crawler, NUMA-aware crawler, and Chaos Crawler retain their distinct source identities and semantics. The optional execution profile describes the observed execution associated with a record; it does not merge their collection roles or move their hot paths through Stovecoil.

## Rust intake and emitter interfaces

The opt-in `probe_engine::CrawlerObservationV2` type is separate from
`CrawlerObservation` (v1). The three producers use the same bounded encoder,
with the expected source supplied explicitly:

```rust
let bytes = observation.encode_for_source(CrawlerSource::NumaAware)?;
let outcome = intake.ingest_numa_aware(&bytes)?;
```

`CrawlerIntakeV2::new()` also exposes `ingest_production_http` and
`ingest_chaos`. The encoder and decoder enforce the same source/kind
matrix as v1. Intake checks raw bytes before deserializing and checks the
encoded byte limit before retaining anything. Attribute roots are depth one;
the 64-node limit includes every root and descendant across all stages.
The decoder rejects unknown properties and enum values, including nested
fields. No input is truncated.

The runtime requires non-null observed/derived values, a positive measurement
timestamp for observed values, and a nonblank evidence reference for derived
values. Unknown values must be null; an unknown parent may have independently
observed children. Optional non-null fields may be omitted, not explicitly
set to null (except the nullable envelope endpoint). Field lengths are UTF-8
byte limits, as in v1.

The in-memory v2 intake retains at most 10,000 records and deduplicates by
(source, source instance, observation ID) within that intake. It does not
upgrade or reinterpret v1 records. The existing v1 durable queue, CLI,
operator-reviewed inventory promotion, and v1 wire type remain unchanged.
v2 durability, mixed-version identity policy, remote transport and actual
source-side integration are separate milestones. Evidence references and
timestamps are retained but their authenticity, freshness, and derivation
are not independently verified by intake.

## Conformance

A v2 emitter must provide a fixture that:
1. round-trips through the strict v2 schema;
2. preserves source identity and observation identity across retry;
3. rejects excessive depth, node count, stage count, attribute count, and serialized size;
4. distinguishes observed, derived, and unknown values;
5. preserves v1 fixtures unchanged;
6. proves that observation intake cannot create authorization or trigger execution.

See `schemas/crawler-observation-v2.schema.json` and `tests/fixtures/crawler/execution-observation-v2.json`.
