# Security model and invariants

> **Plain-language guide:** The security model defines boundaries for people, data and systems. Identity, authorization and evidence are separate decisions. See the [glossary of abbreviations and terms](GLOSSARY.md).

## Trust boundaries

- Operator and signed assessment policy: trusted inputs, still validated.
- Target systems: untrusted and potentially hostile.
- Probe modules: untrusted code; future modules must execute inside supervised isolation.
- Overhauled and YuKKi-OS adapters: authenticated, versioned service boundaries.
- Evidence: untrusted observations until independently reproduced.

## Mandatory invariants

1. Explicit authorization and finite target scope for every assessment.
2. No implicit target discovery outside the approved scope.
3. Default-deny execution; live HTTP is limited to the explicitly authorized bounded primitive and remains non-production-ready pending independent security review.
4. Hard limits on concurrency, duration, memory, output size and queued work.
5. Cancellation and teardown must be reliable and observable.
6. Every test and result carries provenance and a stable version.
7. No credential harvesting, persistence, stealth, destructive actions, or autonomous retaliation.
8. No automatic remediation against production targets without a separate approved workflow.
9. Adaptive logic cannot alter authorization or safety policy.
10. Fail closed when policy, identity, telemetry, or worker health is unavailable.

## Threats to test

- Malformed protocol responses and parser edge cases in synthetic fixtures.
- Probe floods and queue exhaustion.
- Worker crash, timeout, cancellation and teardown races.
- Forged or replayed worker messages.
- Evidence tampering and provenance loss.
- Cross-assessment data leakage.
- Adapter ABI/version mismatch.

## Release implementation status: v0.1.0

The v0.1.0 release implements explicit authorization boundaries, bounded HTTP request scope, pinned-address validation, aggregate admission limits, cancellation, local durable attempt records, provenance-preserving crawler intake, and operator-only asset promotion. Crawler observations, inventory state, and vulnerability intelligence cannot grant authorization or dispatch assessments.

The live HTTP path is a bounded implementation foundation only. It has not received independent security review or deployment qualification and must not be treated as production-ready. The threat model remains active for external module isolation, signed approvals/audit, multi-host operation, filesystem durability, and adapter authentication/versioning.
