# Stovecoil

> **Plain-language guide:** Start with the difference between a vulnerability identifier (CVE), a product identifier (CPE), a severity score (CVSS), the known-exploited catalog (KEV) and an exploitation probability estimate (EPSS). None establishes authorization to assess a target. See the [glossary of abbreviations and terms](docs/GLOSSARY.md).

**Latest published release:** [v0.2.0](https://github.com/rakshas-oss/Stovecoil/releases/tag/v0.2.0) · Published 2026-12-24 UTC. **Current release branch:** [`release/v0.2.0`](https://github.com/rakshas-oss/Stovecoil/tree/release/v0.2.0), initialized at the published source. [Working factors and qualification boundaries](docs/VERSIONING.md#v020-published-scope).

Paired independent releases: [YuKKi-OS v6.31.0](https://github.com/rakshas-oss/YuKKi-OS/releases/tag/v6.31.0) and [Overhauled v1.20.0](https://github.com/rakshas-oss/overhauled/releases/tag/v1.20.0). Stovecoil remains independent and evidence-only at the crawler/Unity integration boundary.

**Authorization-controlled security assessment platform for adversarial validation, network asset intelligence, provenance-aware discovery, and operator-governed assessment workflows.**

Stovecoil is a Rust-first platform for managing controlled security assessment from authorized scope through evidence and operator review. It brings together assessment policy, target authorization, network-asset intelligence, crawler-observation intake, vulnerability intelligence, and auditable assessment workflows.

Stovecoil is designed for adversarial operating conditions, but it is not an unrestricted or autonomous scanning system. Discovery and intelligence help operators understand assets and prioritize review; they do not grant permission to probe. Live assessment requires a separate, explicit authorization decision, bounded request scope, pinned target addresses, resource limits, and cancellation.

## Related Rakshas-OSS projects

- [YuKKi-OS](https://github.com/rakshas-oss/YuKKi-OS) — distributed control plane and crawler runtime; a source of supported observations, not a dependency of Stovecoil.
- [Overhauled](https://github.com/rakshas-oss/overhauled) — separate broker and heterogeneous compute runtime; reports execution and backend outcomes rather than owning Stovecoil's evidence or authorization policy.
- [Kovert](https://github.com/rakshas-oss/Kovert) — hardware topology and provenance research blueprint; any direct evidence exchange is a proposed integration, not an implemented connector.

Each project has its own releases, license and qualification boundaries. Links describe roles and documented integration surfaces, not automatic runtime dependencies.

## Start here: guided setup

From this repository's checkout, with Python 3.8+ and the existing build tools installed:

```sh
python3 scripts/setup.py               # recommended local build
python3 scripts/setup.py --advanced    # smart, host-aware option polls
python3 scripts/setup.py --dry-run     # preview without building
```

On Windows use `py -3` or `python`. The setup does not start services or change runtime security policy. [Setup and advanced profiles](docs/SETUP.md) · use `--list` for scriptable profile names. Native build and deployment instructions remain supported.

## Current implementation status

The repository contains the policy foundation, deterministic synthetic runner, and an initial asynchronous HTTP(S) transport primitive for explicitly authorized HEAD and bounded GET requests. The transport pins DNS resolution to operator-approved addresses, disables proxies and automatic redirects, verifies TLS against the original hostname, and caps response reads. The probe engine now includes an opt-in per-assessment admission scheduler that enforces aggregate request, concurrency and request-start rate limits, bounds pending reservations by the finite request budget, and propagates cancellation to waiting and in-flight futures. The live transport has local HTTP integration fixtures for bounded GET evidence, redirect rejection, pinned-address rejection, in-flight cancellation, and aggregate request-start pacing. Completed probes can be converted into versioned receipts bound to a SHA-256 fingerprint of the exact authorization snapshot; receipt validation checks identity, authorization, target, timestamps, response bounds, and pinned candidate addresses. Receipts explicitly do not claim the actual peer socket address or provide a digital signature. The probe engine includes a durable `LiveAssessmentCoordinator` and bounded batch API: it preflights every caller-supplied request and pinned address before starting any attempt, dispatches sequentially through the existing aggregate scheduler, reports progress, supports cancellation, and exposes durable attempt/receipt retrieval. The local assessment store retains lifecycle state, sequenced audit events, and terminal attempt records. It is single-host storage, not a tamper-proof or distributed audit service. Live assessment is not production-ready; independent security review and deployment qualification remain outstanding.

The intelligence subsystem includes bounded incremental National Vulnerability Database (NVD) retrieval, conditional Cybersecurity and Infrastructure Security Agency (CISA) Known Exploited Vulnerabilities (KEV) and Canadian Cyber Centre feed clients, durable versioned snapshots, transactional cross-feed reconciliation, and an operator-invoked synchronization runner. Intelligence synchronization does not authorize targets or launch assessments.

The vulnerability intelligence layer ingests NVD Common Vulnerabilities and Exposures (CVE) 2.0 data, CISA KEV, and alerts from the Canadian Centre for Cyber Security, part of Communications Security Establishment Canada (CSE). Cyber Centre advisories are parsed with bounded Atom/RSS handling, linked to CVE records only when they explicitly name the CVE, and retained with Canadian advisory serials and source provenance. Entries without CVE identifiers remain available for manual review; product/version matching from free-text advisories is not inferred. NVD Common Platform Enumeration (CPE) match identifiers and version bounds are preserved and can be resolved against concrete CPE dictionary names through the official NVD Match Criteria API. Asset correlation compares inventory CPE 2.3 names against NVD's concrete dictionary expansion using bounded component matching; unresolved, inactive, empty or incomplete criteria remain indeterminate. KEV, Common Vulnerability Scoring System (CVSS) severity scores, Cyber Centre advisory presence and asset criticality prioritize review; they do not establish exploitability or grant authorization. Proposed probes require separate operator approval and a valid live authorization manifest. Advisory references are stored, never fetched automatically.

## Core capabilities

- **[Administrator alerts](docs/ASSET_INVENTORY.md#administrator-alerts)** — [map affected nodes in YuKKi’s browser](docs/ASSET_INVENTORY.md#yukki-browser-topology) or schedule a priority-ordered email digest.

- **Authorization and assessment policy:** keep target selection, permitted methods and paths, resource budgets, and live execution behind explicit operator-approved scope.
- **Network asset intelligence:** retain approved production HTTP discoveries in a durable, operator-curated inventory with source provenance, verified CPE 2.3 identities, and explicit criticality.
- **Vulnerability intelligence:** reconcile NVD, CISA KEV, and Canadian Cyber Centre advisories to support prioritization and operator review.
- **Evidence and auditability:** retain bounded assessment evidence, versioned receipts, lifecycle state, and sequenced local audit events.
- **Operator-governed workflows:** inspect crawler observations, make explicit review decisions, import only approved production HTTP records into inventory, and run read-only CVE triage.
- **Platform capability evidence:** record bounded, versioned OS/CPU/NUMA/GPU/NPU/WASM/sandbox capability observations with provenance, freshness timestamps, and explicit stable/volatile and observed/derived/unknown semantics.
- **Controlled integration:** connect independent discovery and execution systems through bounded, versioned adapters without taking ownership of their runtimes or schedulers.

## Crawler interoperability

Stovecoil provides a bounded, versioned intake contract with three separate entry points for the production network asset/WASM HTTP crawler, the NUMA-aware crawler, and Chaos Crawler. The intake preserves source identity and observation provenance, validates source-specific observation kinds, rejects unsupported schemas and oversized payloads, deduplicates stable source identities, and fails closed at its fixed capacity. The repository includes one JSON conformance fixture per crawler and a stable snake_case wire format. An opt-in local durable queue provides restart recovery, stable-identity replay, and one-way operator review; only production HTTP asset/service/endpoint candidates can be promoted into inventory. The CLI exposes read-only queue inspection and explicit one-way review decisions. Approved production HTTP observations can be imported into a separate durable, operator-curated asset inventory with an operator-supplied CPE 2.3 identity and criticality. An append-only lifecycle ledger records explicit reconfirmation, metadata changes, retirement, and reactivation with actor, timestamp, and rationale; retired assets remain retained but are excluded from active-asset CVE triage. Inventory triage correlates active records against the local CVE intelligence snapshot without initiating network activity. Promotion, lifecycle changes, and inventory import never grant assessment authorization. See [Platform capability evidence](docs/PLATFORM_CAPABILITY_EVIDENCE.md), [Crawler interoperability](docs/CRAWLER_INTEGRATION.md), the [recursive execution observation v2 contract](docs/RECURSIVE_EXECUTION_OBSERVATIONS.md), the [crawler emitter guide](docs/CRAWLER_EMITTER_GUIDE.md), [Operator asset inventory](docs/ASSET_INVENTORY.md), and [EPSS intelligence](docs/EPSS_INTELLIGENCE.md).

Hybrid platform capability evidence is defined separately from crawler intake in [Platform capability evidence](docs/PLATFORM_CAPABILITY_EVIDENCE.md). Stovecoil records adapter observations; YuKKi-OS owns the live capability registry, workload eligibility, pruning, Chaos ranking, and admission; Overhauled reports actual execution and backend outcomes. No scheduler or execution engine is moved into Stovecoil.

The three crawler roles remain distinct: the production HTTP/WASM crawler collects network assets; YuKKi-OS owns NUMA-aware distributed placement, worker lifecycle, and system-level resource scheduling; Chaos Crawler owns controlled adversarial data generation and scenario execution. Stovecoil consumes observations and preserves their provenance; it does not take over crawler execution or scheduling.

## Safety boundary

Stovecoil does not authorize arbitrary internet scanning, credential attacks, persistence, stealth, destructive actions, or autonomous retaliation. Live use requires explicit operator authorization, exact target/path/method scope, pinned DNS addresses, finite rate and resource budgets, audit records, and cancellation. Crawler observations, vulnerability matches, and inventory promotion do not create authorization, resolve targets for probing, or dispatch assessments.

## Quick start

```sh
cargo test --workspace
cargo run -p stovecoil-cli -- demo
```

The following are explicit operator workflows, not part of setup. Review the linked policy and authorization boundaries before using them:

```sh
cargo run -p stovecoil-cli -- sync-once --store ./state/intelligence.json --bootstrap-start 2026-12-04T00:00:00Z
cargo run -p stovecoil-cli -- sync --store ./state/intelligence.json --interval-seconds 3600
cargo run -p stovecoil-cli -- crawler-list --queue ./state/crawler.json
cargo run -p stovecoil-cli -- crawler-review --queue ./state/crawler.json --sequence 12 --decision approve --reviewer operator-1 --rationale "Confirmed against approved inventory record"
cargo run -p stovecoil-cli -- inventory-import --queue ./state/crawler.json --inventory ./state/inventory.json --sequence 12 --asset-id edge-service-12 --cpe23 'cpe:2.3:a:vendor:product:1.2.3:*:*:*:*:*:*:*' --criticality 80
cargo run -p stovecoil-cli -- inventory-list --inventory ./state/inventory.json
cargo run -p stovecoil-cli -- inventory-triage --inventory ./state/inventory.json --store ./state/intelligence.json
cargo run -p stovecoil-cli -- inventory-lifecycle --inventory ./state/inventory.json --asset-id edge-service-12 --action reconfirm --reviewer operator-1 --rationale "Verified still in service"
cargo run -p stovecoil-cli -- inventory-lifecycle --inventory ./state/inventory.json --asset-id edge-service-12 --action retire --reviewer operator-1 --rationale "Decommission confirmed"
cargo run -p stovecoil-cli -- inventory-history --inventory ./state/inventory.json
```

## Ownership boundaries

Stovecoil owns assessment policy, target authorization, probe selection, crawler-observation intake, vulnerability-intelligence reconciliation, and evidence provenance. The production HTTP crawler owns network asset collection; YuKKi-OS owns NUMA-aware distributed placement, worker lifecycle and system-level resource scheduling; Chaos Crawler owns controlled adversarial data generation and scenario execution. Overhauled owns native protocol/runtime primitives and accelerator backends. The adapters do not route crawler hot paths through Stovecoil or alter crawler execution engines.

## Live assessment execution

The live assessment path uses a durable coordinator and an operator-facing bounded batch API. The API preflights every caller-supplied request and pinned address before starting any attempt. Crawler observations remain separate from this API: an operator must independently select targets and provide a valid authorization manifest and pinned addresses. See [Live network probing authorization](docs/LIVE_NETWORK_PROBING.md) for limits and operational semantics.

## Versioning

See [Versioning](docs/VERSIONING.md) for the published release state, workspace package policy, and coordinated release checklist.

## Design

See [Live network probing authorization](docs/LIVE_NETWORK_PROBING.md), [Crawler interoperability](docs/CRAWLER_INTEGRATION.md), [Operator asset inventory](docs/ASSET_INVENTORY.md), [CVE intelligence synchronization](docs/CVE_INTELLIGENCE.md), and [integration contract discovery](docs/INTEGRATION_CONTRACT_DISCOVERY.md).

## License

This project is licensed under the standard MIT License. See [LICENSE](LICENSE) for the complete terms. Copyright (c) 2026 Rakshas-OSS contributors.

## v0.2.0 published scope

The v0.2.0 release includes bounded recursive execution observation v2 and source-emitter interfaces ([#61](https://github.com/rakshas-oss/Stovecoil/pull/61), [#76](https://github.com/rakshas-oss/Stovecoil/pull/76)), bounded platform capability evidence ([#71](https://github.com/rakshas-oss/Stovecoil/pull/71)), and borrowed native capability mask translation ([#72](https://github.com/rakshas-oss/Stovecoil/pull/72)). The opt-in Unity package `com.rakshas.stovecoil` 0.1.0 ([#77](https://github.com/rakshas-oss/Stovecoil/pull/77)) emits local compute-shader capability observations and supplies Rust schema-validation fixtures. Unity reports are evidence only, not attestation, asset promotion, authorization, live assessment dispatch, or scheduling eligibility. Existing v1 intake remains supported; Unity Editor/player qualification and independent security review remain outstanding.

See [changelog](CHANGELOG.md) and [versioning](docs/VERSIONING.md). No tag or package upload is implied.

## v0.1.0 release scope

Stovecoil v0.1.0 is the first published release of the authorization-controlled assessment and intelligence platform. It includes bounded intake for the production HTTP/WASM, NUMA-aware, and Chaos Crawler sources; a durable local crawler queue with operator review; a durable operator-curated asset inventory and append-only lifecycle history; NVD, CISA KEV, Canadian Cyber Centre, and EPSS intelligence workflows; and a bounded authorization-first live HTTP assessment foundation.

The release passed formatting/lint checks and the complete workspace test suite on Ubuntu and Windows. These CI results are not an independent security audit. Live assessment remains non-production-ready pending independent security review and deployment qualification. See [CHANGELOG](CHANGELOG.md) and the [v0.1.0 release](https://github.com/rakshas-oss/Stovecoil/releases/tag/v0.1.0).
 
## Open-science research publication

Read the [Rakshas-OSS research abstract](https://github.com/rakshas-oss/YuKKi-OS/blob/main/docs/RESEARCH_ABSTRACT.md) for Stovecoil’s role in managing security observations and links to the three papers on Zenodo.

This project is part of Aditya Muralidhar's Rakshas-OSS open-science research program. Cite the exact publication version when referencing a specific manuscript.

- **Research Program, v1.2** — [10.5281/zenodo.25617431](https://doi.org/10.5281/zenodo.25617431) ([all versions](https://doi.org/10.5281/zenodo.25182194)).
- **Architectural Review and Reproducibility Assessment, v1.1** — [10.5281/zenodo.25617446](https://doi.org/10.5281/zenodo.25617446) ([all versions](https://doi.org/10.5281/zenodo.25461149)).
- **The Conductor and the Fault Lines, v1.0** — [10.5281/zenodo.25621517](https://doi.org/10.5281/zenodo.25621517) (security, QoS and industrial-control boundaries).

These are open-access research publications, not software-release DOIs, peer-review claims, security audits or evidence of physical hardware/industrial qualification.

See [docs/RESEARCH_PUBLICATION.md](docs/RESEARCH_PUBLICATION.md) for the project-specific research relationship, scope, and citation guidance. Cite the work using the repository's [CITATION.cff](CITATION.cff).

## Unity SDK (preview)

The independently versioned Unity 2022.3+ package `com.rakshas.stovecoil` 0.1.0 emits local Unity capability observations in the existing evidence schema. See [installation, usage, and validation instructions](integrations/unity/package/README.md). It does not probe, authorize, promote, schedule or introduce a Unity dependency into the core runtime.
