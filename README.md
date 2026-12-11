# Stovecoil

**Adaptive security assessment and live network probing for explicitly authorized environments.**

Stovecoil is a Rust-first assessment platform intended to discover and evaluate real services within operator-approved scope. Its primary operational path is bounded live network probing; deterministic synthetic fixtures provide repeatable tests and offline development.

## Current implementation status

The repository contains the policy foundation, deterministic synthetic runner, and an initial asynchronous HTTP(S) transport primitive for explicitly authorized HEAD and bounded GET requests. The transport pins DNS resolution to operator-approved addresses, disables proxies and automatic redirects, verifies TLS against the original hostname, and caps response reads. The probe engine now includes an opt-in per-assessment admission scheduler that enforces aggregate request, concurrency and request-start rate limits, bounds pending reservations by the finite request budget, and propagates cancellation to waiting and in-flight futures. The live transport now has local HTTP integration fixtures for bounded GET evidence, redirect rejection, pinned-address rejection, in-flight cancellation, and aggregate request-start pacing. These tests pass CI. Completed probes can now be converted into versioned receipts bound to a SHA-256 fingerprint of the exact authorization snapshot; receipt validation checks identity, authorization, target, timestamps, response bounds, and pinned candidate addresses. Receipts explicitly do not claim the actual peer socket address or provide a digital signature. The probe engine also includes a `LiveAssessmentCoordinator` that binds one immutable authorization to the aggregate scheduler and local `AssessmentStore`. It journals each attempt before admission, creates validated receipts for successful requests, retains failure/rejection/cancellation outcomes, and marks in-flight work failed on restart rather than assuming success. The store maintains durable lifecycle state, monotonically sequenced audit events, and completed/failed/rejected/cancelled attempt records. It uses an exclusive writer lock, bounded snapshots and atomic write-sync-rename publication. This is a single-host store, not a tamper-proof or distributed audit service. End-to-end job orchestration, durable signing/verification, and independent security review remain outstanding; live assessment is not production-ready.

The intelligence subsystem now includes bounded incremental NVD retrieval, conditional CISA KEV and Canadian Cyber Centre feed clients, durable versioned snapshots, transactional cross-feed reconciliation, and an operator-invoked synchronization runner. The CLI exposes one-shot and repeat modes; repeat mode has a minimum polling delay and stops starting new cycles on Ctrl-C. Intelligence synchronization does not authorize targets or launch assessments.

The vulnerability intelligence layer ingests NVD CVE 2.0, CISA KEV, and the Canadian Centre for Cyber Security (CSE) alerts/advisories feed. Cyber Centre advisories are parsed with bounded Atom/RSS handling, linked to CVE records only when they explicitly name the CVE, and retained with Canadian advisory serials and source provenance. Entries without CVE identifiers remain available for manual review; product/version matching from free-text advisories is not inferred. NVD CPE match identifiers and version bounds are preserved and can be resolved against concrete CPE dictionary names through the official NVD Match Criteria API. Asset correlation compares inventory CPE 2.3 names against NVD's concrete dictionary expansion using bounded component matching; unresolved, inactive, empty or incomplete criteria remain indeterminate. Exhaustive NISTIR 7696 conformance and fuzzing remain future work. The initial resolver is bounded to one page of at most 500 criteria. KEV, CVSS, Cyber Centre advisory presence and asset criticality prioritize review; they do not establish exploitability or grant authorization. Proposed probes require separate operator approval and a valid live authorization manifest. Advisory references are stored, never fetched automatically.

Stovecoil does not authorize arbitrary internet scanning, credential attacks, persistence, stealth, destructive actions, or autonomous retaliation. Live use requires explicit operator authorization, exact target/path/method scope, pinned DNS addresses, finite rate and resource budgets, audit records, and cancellation.

## Quick start

```sh
cargo test --workspace
cargo run -p stovecoil-cli -- demo
cargo run -p stovecoil-cli -- sync-once --store ./state/intelligence.json --bootstrap-start 2026-12-04T00:00:00Z
cargo run -p stovecoil-cli -- sync --store ./state/intelligence.json --interval-seconds 3600
```

## Ownership boundaries

Stovecoil owns assessment policy, target authorization, probe selection and evidence provenance. Overhauled owns native protocol/runtime primitives and accelerator backends. YuKKi-OS owns distributed placement, worker lifecycle and system-level resource scheduling. The three YuKKi-OS crawler systems remain separate and are not routed through Stovecoil.

## Live assessment execution

The live assessment path now includes a durable coordinator and an operator-facing bounded batch API. The API preflights every caller-supplied request and pinned address before starting any attempt, dispatches sequentially through the existing aggregate scheduler, reports progress, supports cancellation, and exposes durable attempt/receipt retrieval. It does not discover targets, resolve DNS, expand authorization, or create a background scanner. See [Live network probing authorization](docs/LIVE_NETWORK_PROBING.md) for limits and operational semantics.

## Design

See [Live network probing authorization](docs/LIVE_NETWORK_PROBING.md), [CVE intelligence synchronization](docs/CVE_INTELLIGENCE.md), and [integration contract discovery](docs/INTEGRATION_CONTRACT_DISCOVERY.md).

## License

Choose a repository license before publishing; dependency-license compatibility has not yet been reviewed.
