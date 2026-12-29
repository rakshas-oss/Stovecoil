# Operator Asset Inventory

> **Plain-language guide:** An asset is a reviewed record of a system or product. CPE identifies its product/version; inventory membership does not authorize assessment. See the [glossary of abbreviations and terms](GLOSSARY.md).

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

Record an explicit lifecycle decision. Supported actions are `reconfirm`, `change`, `retire`, and `reactivate`. A change requires a complete, operator-verified CPE and criticality; target identity can be updated explicitly:

```sh
cargo run -p stovecoil-cli -- inventory-lifecycle \
  --inventory ./state/inventory.json \
  --asset-id edge-service-12 \
  --action change \
  --cpe23 'cpe:2.3:a:vendor:product:1.2.4:*:*:*:*:*:*:*' \
  --criticality 90 \
  --reviewer operator-1 \
  --rationale "Verified installed version and business impact"
```

Retire or reactivate an asset without deleting its record:

```sh
cargo run -p stovecoil-cli -- inventory-lifecycle \
  --inventory ./state/inventory.json \
  --asset-id edge-service-12 \
  --action retire \
  --reviewer operator-1 \
  --rationale "Service decommission confirmed"

cargo run -p stovecoil-cli -- inventory-lifecycle \
  --inventory ./state/inventory.json \
  --asset-id edge-service-12 \
  --action reactivate \
  --reviewer operator-1 \
  --rationale "Service returned under approved ownership"
```

Inspect the complete append-only history:

```sh
cargo run -p stovecoil-cli -- inventory-history --inventory ./state/inventory.json
```

Correlate active inventory against the local intelligence snapshot:

```sh
cargo run -p stovecoil-cli -- inventory-triage \
  --inventory ./state/inventory.json \
  --store ./state/intelligence.json
```

## Inventory semantics

- The inventory is a local, single-host JSON snapshot with an exclusive OS advisory writer lock.
- Snapshot writes use a synced sibling temporary file, atomic rename, and parent-directory sync on Unix.
- The version-2 snapshot is bounded to 64 MiB, 100,000 asset records, and 500,000 lifecycle events; capacity is reject-at-limit, not silent eviction. Version-1 snapshots are accepted and upgraded in memory, then written as version 2 on the next commit.
- Stable source identity is based on the production crawler instance and observation ID. Re-importing identical data is idempotent; conflicting metadata for the same source identity is rejected.
- Asset IDs are operator-assigned and unique within the inventory.
- Original crawler observation and review provenance are retained with the normalized asset.
- Lifecycle events are append-only, globally sequenced within the inventory, and retain actor, timestamp, and required rationale.
- Changes replace only the current projected asset fields; the original discovery record and all prior lifecycle events remain intact. Asset IDs cannot be changed or reused.
- Retirement is an explicit state transition, not deletion. Retired assets remain visible in inventory and history but are excluded from CVE triage. Reactivation requires a separate operator event.
- Reconfirmation and changes are allowed only while active; retirement only from active; reactivation only from retired. Invalid transitions fail closed.
- Lifecycle event count is bounded to 500,000. Projection of current metadata and lifecycle status uses linear passes over retained records/events.
- CPE 2.3 and criticality are supplied by the operator. StoveCoil does not infer installed product versions from crawler summaries or free text.
- The importer performs bounded CPE envelope validation; it is not a substitute for full NISTIR 7696 conformance qualification.
- No automatic deletion, age-based compaction, off-host replication, encryption, or tamper-evident signing is implemented.
- Windows filesystem replacement and power-loss behavior still require deployment-specific qualification.

### YuKKi browser topology

On the same machine, create a private directory accessible only to the administrator. Run this after each successful inventory or intelligence update and at least hourly. The final argument must be an existing directory reserved for alerts.

```sh
mkdir -p "$HOME/.stovecoil-alerts"
chmod 700 "$HOME/.stovecoil-alerts"
./target/release/stovecoil-alerts --yukki ./state/inventory.json ./state/intelligence.json "$HOME/.stovecoil-alerts"
export YUKKI_STOVECOIL_ALERTS="$HOME/.stovecoil-alerts/stovecoil-alerts.json"
yukki-browser
```

Open **Alerts** in [YuKKi-OS v6.35.0](https://github.com/rakshas-oss/YuKKi-OS/releases/tag/v6.35.0)’s native browser. The map connects assessment targets to inventory assets and matched CVEs. It shows the 100 highest-priority pairs and reports any omitted count. Edges represent inventory relationships, not network routes. Keep the file private. Any local writer with access can alter its contents.

The publisher atomically replaces one JSON file, including on clear or failed triage. Monitor nonzero exits separately. A failed write can leave the previous snapshot visible until it expires after 24 hours. Report time indicates when triage ran, independent of feed age. No scheduler is installed automatically.

## Triage semantics

The triage command uses the existing conservative CPE correlation implementation and the CVE records in the selected intelligence snapshot.

- `affected` means the stored CPE evidence matched a vulnerable NVD criterion under the current matcher.
- `indeterminate` means the available CPE expansion or version information is insufficient or ambiguous.
- `not_affected` means the current matcher found the relevant criterion disjoint.
- The priority value is a relative review-ordering score based on available CVSS, KEV, and operator criticality signals. It is not exploitability probability.
- Triage is bounded to 100,000 asset/CVE comparisons per invocation; larger workloads fail closed rather than consuming unbounded CPU or memory.

Triage is read-only. It does not resolve DNS, contact an asset, create a network authorization, generate live probe requests, or dispatch an assessment. A later assessment requires independent operator target selection and a valid authorization manifest.

## Administrator alerts

Build the alert command once and preview it locally with the same snapshots used by `inventory-triage`.

```sh
cargo build --release -p stovecoil-cli --bin stovecoil-alerts
./target/release/stovecoil-alerts ./state/inventory.json ./state/intelligence.json
```

For scheduled email on a host with mail-enabled cron, install the binary in a trusted directory and add these lines to the inventory operator's crontab. Replace the address and paths first. Use a restricted administrator mailbox because the digest contains internal identifiers.

```cron
MAILTO=admin@example.invalid
15 7 * * * /usr/local/bin/stovecoil-alerts /var/lib/stovecoil/inventory.json /var/lib/stovecoil/intelligence.json
```

Cron sends command output through the host mail service. Verify mail routing with a harmless test message before relying on it. Schedule the run after intelligence sync finishes. The command reads local snapshots and does not check freshness, refresh feeds or contact nodes.

- Each run reports only active assets with an `affected` match. It lists each asset/CVE pair once, highest review priority first. Unresolved matches stay visible in `inventory-triage`.
- The digest includes the total and up to 100 rows. Unresolved affected findings repeat on each scheduled run. A quiet successful run means no affected matches in the supplied data.
- Missing inputs, an empty CVE collection, lock errors and workloads above 100,000 comparisons produce an error and nonzero exit. Cron can also mail these diagnostics. Monitor scheduler and mail failures separately.
- Without cron, route standard output to your existing notification service and handle standard error separately. The binary has no built-in mail transport.

## Current limitations

The inventory is intentionally conservative and operator-curated. It does not yet provide multi-host transactions, merge workflows, automatic product/version extraction, continuous asset synchronization, signed inventory attestations, or tamper-evident event signing. Lifecycle history is append-only within the local snapshot, but it is not cryptographically tamper-evident or independently replicated.

## Inventory history in v0.1.0

The v0.1.0 release includes the local durable inventory, exclusive writer locking, bounded atomic snapshots, production-HTTP-only reviewed import, explicit operator-supplied CPE 2.3 and criticality, stable source-identity deduplication, and append-only reconfirm/change/retire/reactivate lifecycle events. Inventory schema v2 reads v1 snapshots and upgrades on the next write.

The inventory remains a single-host operator-curated store. It is not a distributed database or tamper-evident ledger; backups, replication, filesystem durability qualification, asset merge workflows, and signed attestations remain outside this release.
