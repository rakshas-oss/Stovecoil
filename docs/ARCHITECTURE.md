# Architecture

> **Plain-language guide:** The platform collects information, validates boundaries and records evidence. A vulnerability identifier (CVE) or product identifier (CPE) never grants assessment authority. See the [glossary of abbreviations and terms](GLOSSARY.md).

Stovecoil is an authorization-controlled security assessment platform. It owns policy, provenance, asset intelligence, vulnerability intelligence, operator review, and bounded assessment orchestration. It does not own the execution engines or schedulers of the independent crawler and runtime projects.

## Component ownership

| Component | Owns | Must not own |
|---|---|---|
| Stovecoil Core | Target and authorization policy types, CPE/CVE correlation, inventory asset model, intelligence records and snapshots | OS scheduling, crawler execution, native protocol stacks |
| Probe Engine | Bounded crawler intake, durable crawler queue, reviewed promotion, durable asset inventory and append-only asset lifecycle ledger, intelligence synchronization, bounded probe transport and assessment lifecycle | Arbitrary shell execution, unscoped network access, implicit authorization |
| Stovecoil CLI | Explicit operator commands for synchronization, crawler review, inventory import/list/triage/lifecycle/history, simulation | Background discovery, hidden authorization, autonomous target expansion |
| Production HTTP/WASM crawler | Production network asset collection and source-side observation generation | Stovecoil authorization or review decisions |
| YuKKi-OS | NUMA-aware distributed placement, worker lifecycle, system resource scheduling | Stovecoil vulnerability decisions or target authorization |
| Chaos Crawler | Controlled adversarial data generation and reproducible scenario execution | Production asset promotion |
| Overhauled | Native protocol/runtime primitives and accelerator backends | Stovecoil policy decisions |

Adapters and intake contracts are boundary mechanisms. Crawler hot paths remain outside Stovecoil; the platform consumes bounded observations and preserves their provenance.

## Data and operator workflow

1. Independent crawlers emit versioned, bounded observations.
2. Stovecoil validates source identity, observation kind, schema, field bounds, and duplicate identity before durable queue admission.
3. An operator reviews eligible production HTTP asset/service/endpoint candidates. NUMA telemetry and Chaos observations cannot be promoted.
4. An explicit inventory-import command requires an already-approved queue record plus operator-supplied asset ID, CPE 2.3 identity, and criticality.
5. The durable inventory retains the original observation, queue sequence, reviewer, timestamp, and rationale.
6. Explicit operator lifecycle events append reconfirmation, verified metadata changes, retirement, or reactivation. Current metadata and active/retired state are projections of the original record plus the retained event sequence; retired assets remain stored and are excluded from active triage.
7. Inventory triage compares stored CPE data with the local NVD/CISA KEV/Canadian Cyber Centre intelligence snapshot and reports affected, indeterminate, or not-affected outcomes.
8. If an operator chooses to assess a target, that is a separate workflow requiring an independently supplied authorization manifest, exact request scope, pinned addresses, bounded resource policy, and cancellation controls.
9. Assessment evidence, receipts, attempts, and lifecycle events are retained separately from crawler observations and vulnerability intelligence.

## Authorization invariant

Crawler observation, queue approval, inventory import, vulnerability correlation, and triage are not authorization events. None of them may resolve a target for probing, construct a live request, expand target scope, create an authorization manifest, or dispatch an assessment.

Only the separately authorized assessment path can initiate live network activity. It preflights caller-supplied requests and pinned addresses, enforces aggregate admission limits, records attempt lifecycle, supports cancellation, and produces bounded receipts. The current live path remains subject to independent security review and deployment qualification; it is not represented as production-ready.

## Storage boundaries

- Crawler queue, asset inventory, intelligence snapshot, and assessment lifecycle store are separate local single-host stores.
- Each store uses bounded snapshots and an exclusive advisory writer lock.
- Snapshot publication uses a synced staging file and atomic rename; Unix parent-directory synchronization is used where implemented.
- The asset inventory is bounded to 64 MiB, 100,000 base records, and 500,000 append-only lifecycle events. It rejects capacity overflow and conflicting source identities rather than silently evicting or rewriting data.
- Inventory schema version 2 retains version-1 read compatibility. Lifecycle transitions are validated during snapshot load; event sequence gaps, invalid state transitions, unknown assets, and malformed event metadata fail closed.
- Current stores are not distributed databases, tamper-proof audit services, encrypted backups, or power-loss-qualified storage on every supported filesystem.
- No age-only retention or automatic compaction is permitted. Retention policy must preserve review, provenance, identity, and audit semantics.

## Performance and integration invariant

Interoperability work belongs at process and subsystem boundaries. It must not insert serialization, generic broker hops, or repeated capability negotiation into crawler, scheduler, NUMA allocation, or native execution hot paths. Stovecoil's role is to accept bounded observations and orchestrate operator-controlled policy; it does not need to participate in the fast path of any crawler or accelerator.

## Current limitations

The inventory is local and operator-curated. Product/version extraction from free text, multi-host inventory coordination, signed inventory attestations, lifecycle merge workflows and tamper-evident lifecycle signing, full CPE conformance qualification, and off-host replication remain future work. Independent security review and deployment-specific durability qualification remain outstanding before production live assessment.

## Release baseline: v0.1.0

This document describes the architecture shipped in the [v0.1.0 release](https://github.com/rakshas-oss/Stovecoil/releases/tag/v0.1.0). The release includes the bounded three-source crawler intake, durable local crawler queue, operator-reviewed production-HTTP promotion, durable operator-curated inventory with append-only lifecycle events, NVD/CISA KEV/Canadian Cyber Centre intelligence, EPSS sidecar ingestion and ranking, and the bounded authorization-first live HTTP assessment foundation.

The release CI matrix passed formatting/lint checks and the complete workspace test suite on Ubuntu and Windows. This validates the repository's automated gates; it is not an independent security audit, filesystem qualification, or production certification. Live assessment remains non-production-ready pending independent security review and deployment qualification.
