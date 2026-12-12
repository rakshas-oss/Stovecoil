# Operator Asset Inventory

Stovecoil's asset inventory is a durable, operator-curated record set built from observations that have already passed the crawler queue's review gate.

It is intentionally separate from crawler intake, vulnerability intelligence, and assessment authorization.

## Promotion path

1. A production HTTP crawler observation enters the bounded durable crawler queue.
2. An operator reviews the observation with `crawler-review`.
3. Only an approved production HTTP asset, service, or endpoint candidate can be imported.
4. The operator supplies a stable inventory asset ID, a verified CPE 2.3 name, and business criticality (0–100).
5. StoveCoil stores the asset and its original crawler observation, queue sequence, reviewer, review time, and rationale.
6. `inventory-triage` correlates stored inventory against the CVE records already present in the intelligence snapshot.

NUMA-aware placement telemetry and Chaos Crawler observations remain evidence. They cannot be imported as inventory assets. The importer independently checks the source and observation kind; it does not trust a caller-provided asset classification.

## Commands

List the crawler queue and find an observation sequence:

```sh
cargo run -p stovecoil-cli -- crawler-list --queue ./state/crawler.json
```

Review a production HTTP candidate:

```sh
cargo run -p stovecoil-cli -- crawler-review \
  --queue ./state/crawler.json \
  --sequence 12 \
  --decision approve \
  --reviewer operator-1 \
  --rationale "Confirmed against approved inventory source"
```

Import the approved observation. CPE and criticality are explicit operator inputs; they are not inferred from crawler free text:

```sh
cargo run -p stovecoil-cli -- inventory-import \
  --queue ./state/crawler.json \
  --inventory ./state/inventory.json \
  --sequence 12 \
  --asset-id edge-service-12 \
  --cpe23 'cpe:2.3:a:vendor:product:1.2.3:*:*:*:*:*:*:*' \
  --criticality 80
```

List the durable inventory:

```sh
cargo run -p stovecoil-cli -- inventory-list --inventory ./state/inventory.json
```

Correlate inventory against the local intelligence snapshot:

```sh
cargo run -p stovecoil-cli -- inventory-triage \
  --inventory ./state/inventory.json \
  --store ./state/intelligence.json
```

## Inventory semantics

- The inventory is a local, single-host JSON snapshot with an exclusive OS advisory writer lock.
- Snapshot writes use a synced sibling temporary file, atomic rename, and parent-directory sync on Unix.
- The snapshot is bounded to 64 MiB and 100,000 asset records; capacity is reject-at-limit, not silent eviction.
- Stable source identity is based on the production crawler instance and observation ID. Re-importing identical data is idempotent; conflicting metadata for the same source identity is rejected.
- Asset IDs are operator-assigned and unique within the inventory.
- Original crawler observation and review provenance are retained with the normalized asset.
- CPE 2.3 and criticality are supplied by the operator. StoveCoil does not infer installed product versions from crawler summaries or free text.
- The importer performs bounded CPE envelope validation; it is not a substitute for full NISTIR 7696 conformance qualification.
- No automatic deletion, age-based compaction, off-host replication, encryption, or tamper-evident signing is implemented.
- Windows filesystem replacement and power-loss behavior still require deployment-specific qualification.

## Triage semantics

The triage command uses the existing conservative CPE correlation implementation and the CVE records in the selected intelligence snapshot.

- `affected` means the stored CPE evidence matched a vulnerable NVD criterion under the current matcher.
- `indeterminate` means the available CPE expansion or version information is insufficient or ambiguous.
- `not_affected` means the current matcher found the relevant criterion disjoint.
- The priority value is a relative review-ordering score based on available CVSS, KEV, and operator criticality signals. It is not exploitability probability.
- Triage is bounded to 1,000,000 asset/CVE comparisons per invocation; larger workloads fail closed rather than consuming unbounded CPU or memory.

Triage is read-only. It does not resolve DNS, contact an asset, create a network authorization, generate live probe requests, or dispatch an assessment. A later assessment requires independent operator target selection and a valid authorization manifest.

## Current limitations

The inventory is intentionally conservative and operator-curated. It does not yet provide multi-host transactions, asset lifecycle history, merge/retirement workflows, automatic product/version extraction, continuous asset synchronization, or signed inventory attestations. Those should be added only with explicit identity, provenance, and retention semantics.
