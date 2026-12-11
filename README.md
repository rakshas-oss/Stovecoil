# Stovecoil

**Adaptive security assessment and live network probing for explicitly authorized environments.**

Stovecoil is a Rust-first assessment platform intended to discover and evaluate real services within operator-approved scope. Its primary operational path is bounded live network probing; deterministic synthetic fixtures provide repeatable tests and offline development.

## Current implementation status

The repository contains the policy foundation and deterministic synthetic runner. The live-network authorization model is being introduced as the next execution tier; a validated request is not yet a functioning transport backend. The first live tier is limited to explicitly allowlisted HTTP/HTTPS HEAD and bounded GET checks.

Stovecoil does not authorize arbitrary internet scanning, credential attacks, persistence, stealth, destructive actions, or autonomous retaliation. Live use requires explicit operator authorization, exact target/path/method scope, pinned DNS addresses, finite rate and resource budgets, audit records, and cancellation.

## Quick start

```sh
cargo test --workspace
cargo run -p stovecoil-cli -- demo
```

## Ownership boundaries

Stovecoil owns assessment policy, target authorization, probe selection and evidence provenance. Overhauled owns native protocol/runtime primitives and accelerator backends. YuKKi-OS owns distributed placement, worker lifecycle and system-level resource scheduling. The three YuKKi-OS crawler systems remain separate and are not routed through Stovecoil.

## Design

See [Live network probing authorization](docs/LIVE_NETWORK_PROBING.md) and [integration contract discovery](docs/INTEGRATION_CONTRACT_DISCOVERY.md).

## License

Choose a repository license before publishing; dependency-license compatibility has not yet been reviewed.
