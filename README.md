# Stovecoil

**Adaptive security assessment and live network probing for explicitly authorized environments.**

Stovecoil is a Rust-first assessment platform intended to discover and evaluate real services within operator-approved scope. Its primary operational path is bounded live network probing; deterministic synthetic fixtures provide repeatable tests and offline development.

## Current implementation status

The repository contains the policy foundation, deterministic synthetic runner, and an initial asynchronous HTTP(S) transport primitive for explicitly authorized HEAD and bounded GET requests. The transport pins DNS resolution to operator-approved addresses, disables proxies and automatic redirects, verifies TLS against the original hostname, and caps response reads. The probe engine now includes an opt-in per-assessment admission scheduler that enforces aggregate request, concurrency and request-start rate limits, bounds pending reservations by the finite request budget, and propagates cancellation to waiting and in-flight futures. The live transport has local HTTP integration fixtures for bounded GET evidence, redirect rejection, pinned-address rejection, in-flight cancellation, and aggregate request-start pacing. Completed probes can be converted into versioned receipts bound to a SHA-256 fingerprint of the exact authorization snapshot; receipt validation checks identity, authorization, target, timestamps, response bounds, and pinned candidate addresses. Receipts explicitly do not claim the actual peer socket address or provide a digital signature. The probe engine includes a durable `LiveAssessmentCoordinator` and bounded batch API: it preflights every caller-supplied request and pinned address before starting any attempt, dispatches sequentially through the existing aggregate scheduler, reports progress, supports cancellation, and exposes durable attempt/receipt retrieval. The local assessment store retains lifecycle state, sequenced audit events, and terminal attempt records. It is single-host storage, not a tamper-proof or distributed audit service. Live assessment is not production-ready; independent security review and deployment qualification remain outstanding.

The intelligence subsystem includes bounded incremental NVD retrieval, conditional CISA KEV and Canadian Cyber Centre feed clients, durable versioned snapshots, transactional cross-feed reconciliation, and an operator-invoked synchronization runner. Intelligence synchronization does not authorize targets or launch assessments.

The vulnerability intelligence layer ingests NVD CVE 2.0, CISA KEV, and the Canadian Centre for Cyber Security (CSE) alerts/advisories feed. Cyber Centre advisories are parsed with bounded Atom/RSS handling, linked to CVE records only when they explicitly name the CVE, and retained with Canadian advisory serials and source provenance. Entries without CVE identifiers remain available for manual review; product/version matching from free-text advisories is not inferred. NVD CPE match identifiers and version bounds are preserved and can be resolved against concrete CPE dictionary names through the official NVD Match Criteria API. Asset correlation compares inventory CPE 2.3 names against NVD's concrete dictionary expansion using bounded component matching; unresolved, inactive, empty or incomplete criteria remain indeterminate. KEV, CVSS, Cyber Centre advisory presence and asset criticality prioritize review; they do not establish exploitability or grant authorization. Proposed probes require separate operator approval and a valid live authorization manifest. Advisory references are stored, never fetched automatically.

## Crawler interoperability

Stovecoil provides a bounded, versioned intake contract with three separate entry points for the production network asset/WASM HTTP crawler, the NUMA-aware crawler, and Chaos Crawler. The intake preserves source identity and observation provenance, validates source-specific observation kinds, rejects unsupported schemas and oversized payloads, deduplicates stable source identities, and fails closed at its fixed capacity. The repository includes one JSON conformance fixture per crawler and a stable snake_case wire format. An opt-in local durable queue provides restart recovery, stable-identity replay, and one-way operator review; only production HTTP asset/service/endpoint candidates can be promoted into inventory. The CLI now exposes read-only queue inspection and explicit one-way review decisions. Promotion never grants assessment authorization. See [Crawler interoperability](docs/CRAWLER_INTEGRATION.md) and the [crawler emitter guide](docs/CRAWLER_EMITTER_GUIDE.md).

## Safety boundary

Stovecoil does not authorize arbitrary internet scanning, credential attacks, persistence, stealth, destructive actions, or autonomous retaliation. Live use requires explicit operator authorization, exact target/path/method scope, pinned DNS addresses, finite rate and resource budgets, audit records, and cancellation.

## Quick start

```sh
cargo test --workspace
cargo run -p stovecoil-cli -- demo
cargo run -p stovecoil-cli -- sync-once --store ./state/intelligence.json --bootstrap-start 2026-12-04T00:00:00Z
cargo run -p stovecoil-cli -- sync --store ./state/intelligence.json --interval-seconds 3600
cargo run -p stovecoil-cli -- crawler-list --queue ./state/crawler.json
cargo run -p stovecoil-cli -- crawler-review --queue ./state/crawler.json --sequence 12 --decision approve --reviewer operator-1 --rationale "Confirmed against approved inventory record"
```

## Ownership boundaries

Stovecoil owns assessment policy, target authorization, probe selection, crawler-observation intake, and evidence provenance. The production HTTP crawler owns network asset collection; YuKKi-OS owns NUMA-aware distributed placement, worker lifecycle and system-level resource scheduling; Chaos Crawler owns controlled adversarial data generation and scenario execution. Overhauled owns native protocol/runtime primitives and accelerator backends. The adapters do not route crawler hot paths through Stovecoil or alter crawler execution engines.

## Live assessment execution

The live assessment path uses a durable coordinator and an operator-facing bounded batch API. The API preflights every caller-supplied request and pinned address before starting any attempt. Crawler observations remain separate from this API: an operator must independently select targets and provide a valid authorization manifest and pinned addresses. See [Live network probing authorization](docs/LIVE_NETWORK_PROBING.md) for limits and operational semantics.

## Design

See [Live network probing authorization](docs/LIVE_NETWORK_PROBING.md), [Crawler interoperability](docs/CRAWLER_INTEGRATION.md), [CVE intelligence synchronization](docs/CVE_INTELLIGENCE.md), and [integration contract discovery](docs/INTEGRATION_CONTRACT_DISCOVERY.md).

## License

Choose a repository license before publishing; dependency-license compatibility has not yet been reviewed.
