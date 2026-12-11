# Stovecoil

**Adaptive adversarial security research for authorized environments.**

Stovecoil is a Rust-first security assessment and defensive-validation platform designed to integrate with Rakshas-OSS Overhauled (native execution and acceleration) and YuKKi-OS (distributed orchestration).

## Current status

This bootstrap is a deliberately narrow, simulation-first foundation. It includes a Cargo workspace with typed assessment policy, deterministic synthetic probes, bounded execution settings, explicit authorization scope, and a draft C ABI for a future Overhauled C++ adapter.

It does **not** perform live network scanning, exploitation, credential collection, persistence, lateral movement, or retaliation. Live assessment support requires explicit authorization, target scoping, rate limits, auditability, and a separate security review.

## Quick start

```sh
cargo test --workspace
cargo run -p stovecoil-cli -- demo
```

## Ownership boundaries

Stovecoil owns assessment policy, evidence provenance and adaptive test selection. Overhauled owns native protocol/runtime primitives and accelerator backends. YuKKi-OS owns distributed placement, worker lifecycle and system-level resource scheduling. Stovecoil must not fork or silently duplicate those subsystems.

## License

Choose a repository license before publishing; dependency-license compatibility has not yet been reviewed.
