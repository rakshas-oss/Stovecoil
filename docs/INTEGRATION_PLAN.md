# Integration plan

## Phase 0 — Bootstrap (this repository state)

- Cargo workspace, shared policy types and deterministic synthetic runner.
- C ABI draft for future native integration.
- CI compiles and tests the Rust workspace.

## Phase 1 — Overhauled adapter

- Confirm Overhauled's supported C++ integration surface before implementation.
- Add a narrow adapter crate and native shim using the versioned C ABI.
- Exchange length-delimited request/evidence buffers; define ownership and error semantics.
- Reuse Overhauled protocol parsers and acceleration interfaces; do not duplicate them.
- Add ABI compatibility tests and cross-language conformance fixtures.

## Phase 2 — YuKKi-OS orchestration

- Define a transport-neutral job envelope and worker capability manifest.
- YuKKi-OS owns placement, NUMA policy, worker lifecycle and resource enforcement.
- Stovecoil owns assessment policy, test catalogue, evidence and adaptation.
- Require authenticated worker identity, bounded queues, cancellation, leases and teardown.
- Start with one-node synthetic jobs, then multi-node synthetic jobs.

## Phase 3 — Adaptive intelligence

- Begin with deterministic rules and confidence calibration.
- Add contextual ranking only after a labelled synthetic corpus exists.
- Evaluate precision, recall, calibration, reproducibility and test cost.
- Learning can reorder tests but cannot widen scope or alter guardrails.

## Phase 4 — Controlled validation

- Add isolated vulnerable fixtures and safe proof-of-condition checks.
- Require explicit per-assessment authorization and environment attestations.
- Conduct a separate threat model and security review before any live-target capability.

## Compatibility strategy

- Version the Rust workspace and C ABI independently.
- Use capability negotiation, not assumptions about installed backends.
- Treat absent accelerators as normal; retain a CPU path.
- Keep Overhauled and YuKKi-OS optional at build time for standalone tests.
- Pin integration versions and test supported version pairs in CI.
